package main

// Hardened SSE relay (Tier-Drop-style signalling).
//
// Requires Go 1.21+ (builtin min, http.NewResponseController, http.MaxBytesError).
//
// Environment variables (all optional):
//   ADDR             listen address                       (default ":8080")
//   ALLOWED_ORIGINS  comma-separated exact origins for CORS (default: none, same-origin only)
//   TRUSTED_PROXIES  comma-separated CIDRs of reverse proxies whose last
//                    X-Forwarded-For entry may be trusted   (default: none)

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxClientsPerRoom = 32
	maxRooms          = 500
	maxSSEPerIP       = 10

	maxTextBodySize = 256 << 10 // 256 KiB per text CRDT message
	maxFileBodySize = 20 << 20  // 20 MiB per file message; supports up to 10 MB files with encryption/base64 overhead
	clientBufSize   = 32        // buffer per client for bursty updates (e.g. fast typing)

	roomIdleTimeout = 30 * time.Minute
	keepAliveEvery  = 20 * time.Second
	writeTimeout    = 30 * time.Second // a client that can't take a write in this time is dropped

	maxTrackedIPs = 100_000
)

var roomNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`)

// ---------------------------------------------------------------------------
// Configuration from environment
// ---------------------------------------------------------------------------

var (
	allowedOrigins = map[string]bool{}
	trustedProxies []*net.IPNet
)

func loadConfig() {
	for _, o := range strings.Split(os.Getenv("ALLOWED_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowedOrigins[o] = true
		}
	}
	for _, c := range strings.Split(os.Getenv("TRUSTED_PROXIES"), ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			log.Fatalf("bad TRUSTED_PROXIES entry %q: %v", c, err)
		}
		trustedProxies = append(trustedProxies, n)
	}
}

// ---------------------------------------------------------------------------
// Rate limiting (real token bucket, one mutex, pruned)
// ---------------------------------------------------------------------------

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	m     map[string]*bucket
	burst float64
	rate  float64 // tokens per second
}

func newLimiter(burst int, per time.Duration) *limiter {
	return &limiter{
		m:     make(map[string]*bucket),
		burst: float64(burst),
		rate:  float64(burst) / per.Seconds(),
	}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= maxTrackedIPs {
			l.gcLocked(now)
			if len(l.m) >= maxTrackedIPs {
				return false // fail closed if still full after GC
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// gc drops buckets that have fully refilled (i.e. are indistinguishable from new).
func (l *limiter) gc() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(time.Now())
}

func (l *limiter) gcLocked(now time.Time) {
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.m, k)
		}
	}
}

var (
	sendLimiter   = newLimiter(120, time.Second)
	fileLimiter   = newLimiter(1, 20*time.Second) // 1 file per 20 seconds
	sseLimiter    = newLimiter(10, time.Minute)
	fileUploadSem = make(chan struct{}, 8) // cap concurrent large file body allocations
)

func gcLimiters(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sendLimiter.gc()
			fileLimiter.gc()
			sseLimiter.gc()
		}
	}
}

// ---------------------------------------------------------------------------
// Concurrent SSE connections per IP
// ---------------------------------------------------------------------------

var (
	connMu     sync.Mutex
	connPerKey = make(map[string]int)
)

func acquireConn(key string) bool {
	connMu.Lock()
	defer connMu.Unlock()
	if connPerKey[key] >= maxSSEPerIP {
		return false
	}
	connPerKey[key]++
	return true
}

func releaseConn(key string) {
	connMu.Lock()
	defer connMu.Unlock()
	if connPerKey[key] <= 1 {
		delete(connPerKey, key)
	} else {
		connPerKey[key]--
	}
}

// ---------------------------------------------------------------------------
// Client identification
// ---------------------------------------------------------------------------

func isTrustedProxy(ip net.IP) bool {
	for _, n := range trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientKey returns the rate-limit key for a request: the peer IP, or, when the
// peer is a trusted proxy, the last X-Forwarded-For entry (the one that proxy
// appended). IPv6 addresses are collapsed to their /64 so one host can't mint
// unlimited keys.
func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if isTrustedProxy(ip) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				p := net.ParseIP(strings.TrimSpace(parts[i]))
				if p == nil {
					break
				}
				ip = p
				if !isTrustedProxy(p) {
					break
				}
			}
		}
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// ---------------------------------------------------------------------------
// CORS / origin checking
// ---------------------------------------------------------------------------

// isHTTPS reports whether the request arrived over TLS directly or via a
// trusted reverse proxy that set X-Forwarded-Proto: https.
func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && isTrustedProxy(ip) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

// checkOrigin returns false if the request must be rejected. Requests without
// an Origin header (curl, same-origin GETs) pass unless Sec-Fetch-Site marks
// them cross-site; cross-origin requests must be in the allowlist.
func checkOrigin(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			return false
		}
		return true
	}
	if allowedOrigins[origin] {
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Origin", origin)
		return true
	}
	if u, err := url.Parse(origin); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host == r.Host {
		if isHTTPS(r) && u.Scheme != "https" {
			return false
		}
		return true // same-origin
	}
	return false
}

// ---------------------------------------------------------------------------
// Rooms and clients
// ---------------------------------------------------------------------------

type Client struct {
	ch   chan []byte   // never closed; readers exit via done / request context
	done chan struct{} // closed when the client is evicted
	once sync.Once
}

func newClient() *Client {
	return &Client{ch: make(chan []byte, clientBufSize), done: make(chan struct{})}
}

func (c *Client) kick() { c.once.Do(func() { close(c.done) }) }

type Room struct {
	mu      sync.Mutex
	clients map[*Client]struct{}
	lastAct time.Time
}

var (
	roomsMu sync.Mutex
	rooms   = make(map[string]*Room)
)

var errTooManyRooms = errors.New("too many rooms")

// getOrCreateRoom is used by the SSE endpoint only.
func getOrCreateRoom(name string) (*Room, error) {
	roomsMu.Lock()
	defer roomsMu.Unlock()

	if r, ok := rooms[name]; ok {
		return r, nil
	}
	if len(rooms) >= maxRooms {
		return nil, errTooManyRooms
	}
	r := &Room{clients: make(map[*Client]struct{}), lastAct: time.Now()}
	rooms[name] = r
	return r, nil
}

// lookupRoom never creates rooms; /api/send uses it so that POSTing can't be
// used to exhaust the room table.
func lookupRoom(name string) *Room {
	roomsMu.Lock()
	defer roomsMu.Unlock()
	return rooms[name]
}

func cleanupIdleRooms(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		roomsMu.Lock() // lock order: roomsMu -> room.mu
		for name, room := range rooms {
			room.mu.Lock()
			if len(room.clients) == 0 && now.Sub(room.lastAct) > roomIdleTimeout {
				delete(rooms, name)
			}
			room.mu.Unlock()
		}
		roomsMu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Static files without directory listings
// ---------------------------------------------------------------------------

type noListFS struct{ fs http.FileSystem }

func (n noListFS) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.IsDir() {
		idx, err := n.fs.Open(strings.TrimSuffix(name, "/") + "/index.html")
		if err != nil {
			f.Close()
			return nil, os.ErrNotExist
		}
		idx.Close()
	}
	return f, nil
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		// Room names live in the query string; don't leak them via Referer.
		h.Set("Referrer-Policy", "no-referrer")
		// Adjust if your index.html uses inline scripts/styles or external hosts.
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com https://esm.sh; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	loadConfig()

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Cancelled on shutdown so long-lived SSE handlers return and Shutdown can finish.
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	go cleanupIdleRooms(baseCtx)
	go gcLimiters(baseCtx)

	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(noListFS{http.Dir("./public")}))
	mux.HandleFunc("/api/events", handleEvents)
	mux.HandleFunc("/api/send", handleSend)

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           secureHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      0, // SSE; per-write deadlines are set in handleEvents
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}

	go func() {
		<-sigCtx.Done()
		cancelBase()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Printf("relay listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// GET /api/events?room=...
// ---------------------------------------------------------------------------

func handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !checkOrigin(w, r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}

	key := clientKey(r)
	if !sseLimiter.allow(key) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	roomName := r.URL.Query().Get("room")
	if !roomNameRe.MatchString(roomName) {
		http.Error(w, "invalid room", http.StatusBadRequest)
		return
	}

	if !acquireConn(key) {
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	defer releaseConn(key)

	room, err := getOrCreateRoom(roomName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	client := newClient()
	room.mu.Lock()
	if len(room.clients) >= maxClientsPerRoom {
		room.mu.Unlock()
		http.Error(w, "room full", http.StatusServiceUnavailable)
		return
	}
	room.clients[client] = struct{}{}
	room.lastAct = time.Now()
	room.mu.Unlock()

	// Do NOT close client.ch here: handleSend may still be about to send on it.
	defer func() {
		room.mu.Lock()
		delete(room.clients, client)
		room.lastAct = time.Now()
		room.mu.Unlock()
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
			return
		case <-ping.C:
			if err := write([]byte(": ping\n\n")); err != nil {
				return
			}
		case frame := <-client.ch:
			// frame is pre-formatted as "data: <compacted-json>\n\n" and shared read-only
			// across all recipients in the room (zero per-client buffer allocation).
			if err := write(frame); err != nil {
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// POST /api/send?room=...
// ---------------------------------------------------------------------------

func handleSend(w http.ResponseWriter, r *http.Request) {
	if !checkOrigin(w, r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}

	// Preflight must be handled before the method check.
	if r.Method == http.MethodOptions {
		h := w.Header()
		h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	roomName := r.URL.Query().Get("room")
	if !roomNameRe.MatchString(roomName) {
		http.Error(w, "invalid room", http.StatusBadRequest)
		return
	}

	room := lookupRoom(roomName)
	if room == nil {
		http.Error(w, "unknown room", http.StatusNotFound)
		return
	}

	key := clientKey(r)
	isFile := r.URL.Query().Get("kind") == "file" || r.ContentLength > maxTextBodySize
	limitBytes := int64(maxTextBodySize)
	if isFile {
		if !fileLimiter.allow(key) {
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
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, limitBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}

	// Pre-frame as "data: <compacted-json>\n\n" once: guarantees well-formed JSON
	// with no raw CR/LF and avoids allocating a copy per recipient in handleEvents.
	var frameBuf bytes.Buffer
	frameBuf.Grow(len(raw) + 8)
	frameBuf.WriteString("data: ")
	if err := json.Compact(&frameBuf, raw); err != nil {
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

	for _, c := range clients {
		select {
		case c.ch <- frame: // frame is read-only after this point; shared between clients
		default:
			c.kick() // slow client: disconnect it instead of silently losing messages
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "sent"})
}
