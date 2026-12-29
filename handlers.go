package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// GET /api/events
// ---------------------------------------------------------------------------

func handleEvents(w http.ResponseWriter, r *http.Request) {
	if !checkOrigin(w, r) {
		slog.Warn("sse origin rejected",
			"client", clientKey(r),
			"origin", sanitizeLogValue(r.Header.Get("Origin")),
			"sec_fetch_site", sanitizeLogValue(r.Header.Get("Sec-Fetch-Site")),
		)
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}

	// Preflight must be handled before the method check.
	if r.Method == http.MethodOptions {
		h := w.Header()
		h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "X-Room-Id, X-Room-Auth")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	key := clientKey(r)
	if !sseLimiter.allow(key) {
		slog.Warn("sse rate limit exceeded", "client", key)
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	roomName := strings.TrimSpace(r.Header.Get("X-Room-Id"))
	if !roomNameRe.MatchString(roomName) {
		slog.Warn("sse invalid room", "client", key)
		http.Error(w, "invalid room", http.StatusBadRequest)
		return
	}
	tag := roomTag(roomName)

	roomAuth := strings.TrimSpace(r.Header.Get("X-Room-Auth"))
	if len(roomAuth) < minRoomAuthLen || len(roomAuth) > maxRoomAuthLen {
		slog.Warn("sse missing or invalid room auth", "client", key, "room", tag)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if !acquireConn(key) {
		slog.Warn("sse too many connections", "client", key, "limit", maxSSEPerIP)
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	defer releaseConn(key)

	roomKey := compositeRoomKey(roomName, roomAuth)
	room, err := getOrCreateRoom(roomKey, tag)
	if err != nil {
		slog.Warn("sse room unavailable", "client", key, "error", err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	client := newClient()
	room.mu.Lock()
	if len(room.clients) >= maxClientsPerRoom {
		room.mu.Unlock()
		slog.Warn("sse room full", "client", key, "room", tag, "limit", maxClientsPerRoom)
		http.Error(w, "room full", http.StatusServiceUnavailable)
		return
	}
	room.clients[client] = struct{}{}
	room.lastAct = time.Now()
	clientCount := len(room.clients)
	room.mu.Unlock()

	startedAt := time.Now()
	disconnectReason := "client_closed"
	slog.Info("sse client connected", "client", key, "room", tag, "room_clients", clientCount)

	// Do NOT close client.ch here: handleSend may still be about to send on it.
	defer func() {
		room.mu.Lock()
		delete(room.clients, client)
		room.lastAct = time.Now()
		remaining := len(room.clients)
		room.mu.Unlock()

		level := slog.LevelInfo
		if disconnectReason != "client_closed" {
			level = slog.LevelWarn
		}
		slog.Log(r.Context(), level, "sse client disconnected",
			"client", key,
			"room", tag,
			"reason", disconnectReason,
			"duration_ms", time.Since(startedAt).Milliseconds(),
			"room_clients", remaining,
		)
	}()

	rc := http.NewResponseController(w)
	write := func(b []byte) error {
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout)) // drop stalled clients
		if _, err := w.Write(b); err != nil {
			return err
		}
		return rc.Flush()
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // useful behind nginx

	if err := write([]byte("data: {\"type\":\"connected\"}\n\n")); err != nil {
		disconnectReason = "initial_write_error"
		return
	}

	ctx := r.Context()
	ping := time.NewTicker(keepAliveEvery)
	defer ping.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-client.done: // evicted: couldn't keep up
			disconnectReason = "evicted_slow_client"
			return
		case <-ping.C:
			if err := write([]byte(": ping\n\n")); err != nil {
				disconnectReason = "ping_write_error"
				return
			}
		case frame := <-client.ch:
			client.dequeue(frame)
			// frame is pre-formatted as "data: <compacted-json>\n\n" and shared read-only
			// across all recipients in the room (zero per-client buffer allocation).
			if err := write(frame); err != nil {
				disconnectReason = "write_error"
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// POST /api/send
// ---------------------------------------------------------------------------

func handleSend(w http.ResponseWriter, r *http.Request) {
	if !checkOrigin(w, r) {
		slog.Warn("send origin rejected",
			"client", clientKey(r),
			"origin", sanitizeLogValue(r.Header.Get("Origin")),
			"sec_fetch_site", sanitizeLogValue(r.Header.Get("Sec-Fetch-Site")),
		)
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}

	// Preflight must be handled before the method check.
	if r.Method == http.MethodOptions {
		h := w.Header()
		h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type, X-Room-Id, X-Room-Auth")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	key := clientKey(r)
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "application/json" {
		slog.Debug("send unsupported content type",
			"client", key,
			"content_type", sanitizeLogValue(ct),
		)
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	roomName := strings.TrimSpace(r.Header.Get("X-Room-Id"))
	if !roomNameRe.MatchString(roomName) {
		slog.Warn("send invalid room", "client", key)
		http.Error(w, "invalid room", http.StatusBadRequest)
		return
	}
	tag := roomTag(roomName)

	// Require X-Room-Auth before lookupRoom so unauthenticated probes can't enumerate rooms.
	roomAuth := strings.TrimSpace(r.Header.Get("X-Room-Auth"))
	if len(roomAuth) < minRoomAuthLen || len(roomAuth) > maxRoomAuthLen {
		slog.Warn("send missing or invalid room auth", "client", key, "room", tag)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	roomKey := compositeRoomKey(roomName, roomAuth)
	room := lookupRoom(roomKey)
	if room == nil {
		slog.Debug("send unknown room", "client", key, "room", tag)
		http.Error(w, "unknown room", http.StatusNotFound)
		return
	}

	isFile := r.URL.Query().Get("kind") == "file" || r.ContentLength > maxTextBodySize
	limitBytes := int64(maxTextBodySize)
	if isFile {
		if !fileLimiter.allow(key) {
			slog.Warn("send file rate limit exceeded", "client", key, "room", tag)
			http.Error(w, "file rate limit exceeded (max 1 file per 20 seconds)", http.StatusTooManyRequests)
			return
		}
		limitBytes = maxFileBodySize
		select {
		case fileUploadSem <- struct{}{}:
			defer func() { <-fileUploadSem }()
		case <-r.Context().Done():
			return
		}
	} else {
		if !sendLimiter.allow(key) {
			slog.Warn("send text rate limit exceeded", "client", key, "room", tag)
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, limitBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			slog.Warn("send payload too large",
				"client", key,
				"room", tag,
				"is_file", isFile,
				"limit_bytes", limitBytes,
			)
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		slog.Warn("send bad request body", "client", key, "room", tag, "reason", "read_error")
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}

	// Pre-frame as "data: <compacted-json>\n\n" once: guarantees well-formed JSON
	// with no raw CR/LF and avoids allocating a copy per recipient in handleEvents.
	var frameBuf bytes.Buffer
	frameBuf.Grow(len(raw) + 8)
	frameBuf.WriteString("data: ")
	if err := json.Compact(&frameBuf, raw); err != nil {
		slog.Warn("send invalid json", "client", key, "room", tag, "reason", "invalid_json")
		http.Error(w, "body must be valid JSON", http.StatusBadRequest)
		return
	}
	frameBuf.WriteString("\n\n")
	frame := frameBuf.Bytes()

	// Snapshot recipients under the lock, broadcast outside it.
	room.mu.Lock()
	clients := make([]*Client, 0, len(room.clients))
	for c := range room.clients {
		clients = append(clients, c)
	}
	room.lastAct = time.Now()
	room.mu.Unlock()

	evicted := 0
	for _, c := range clients {
		if !c.enqueue(frame) {
			evicted++
		}
	}

	if evicted > 0 {
		slog.Warn("evicted slow sse clients",
			"room", tag,
			"evicted", evicted,
			"recipients", len(clients),
		)
	}
	if isFile {
		slog.Info("relayed file payload",
			"client", key,
			"room", tag,
			"bytes", len(raw),
			"recipients", len(clients),
			"evicted", evicted,
		)
	} else {
		slog.Debug("relayed text payload",
			"client", key,
			"room", tag,
			"bytes", len(raw),
			"recipients", len(clients),
			"evicted", evicted,
		)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "sent"})
}
