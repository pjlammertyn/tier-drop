package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testRoomAuth = "valid-room-auth-token-123456"

func TestHandleEvents_Errors(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		target    string
		origin    string
		setup     func(t *testing.T)
		wantCode  int
		wantAllow string
	}{
		{
			name:      "POST not allowed",
			method:    http.MethodPost,
			target:    "/api/events?room=roomAlpha1",
			wantCode:  http.StatusMethodNotAllowed,
			wantAllow: "GET",
		},
		{
			name:     "disallowed cross-origin",
			method:   http.MethodGet,
			target:   "/api/events?room=roomAlpha1",
			origin:   "https://evil.example",
			wantCode: http.StatusForbidden,
		},
		{
			name:     "invalid room",
			method:   http.MethodGet,
			target:   "/api/events?room=short",
			wantCode: http.StatusBadRequest,
		},
		{
			name:   "exhausted sseLimiter",
			method: http.MethodGet,
			target: "/api/events?room=roomAlpha1",
			setup: func(_ *testing.T) {
				for i := 0; i < 10; i++ {
					sseLimiter.allow("192.0.2.1")
				}
			},
			wantCode: http.StatusTooManyRequests,
		},
		{
			name:   "maxSSEPerIP already acquired",
			method: http.MethodGet,
			target: "/api/events?room=roomAlpha1",
			setup: func(_ *testing.T) {
				for i := 0; i < maxSSEPerIP; i++ {
					acquireConn("192.0.2.1")
				}
			},
			wantCode: http.StatusTooManyRequests,
		},
		{
			name:   "maxRooms reached",
			method: http.MethodGet,
			target: "/api/events?room=roomOverflow",
			setup: func(_ *testing.T) {
				roomsMu.Lock()
				for i := 0; i < maxRooms; i++ {
					rooms[fmt.Sprintf("room-%04d", i)] = &Room{clients: map[*Client]struct{}{newClient(): {}}, lastAct: time.Now()}
				}
				roomsMu.Unlock()
			},
			wantCode: http.StatusServiceUnavailable,
		},
		{
			name:   "maxClientsPerRoom reached",
			method: http.MethodGet,
			target: "/api/events?room=roomFull1",
			setup: func(t *testing.T) {
				r, err := getOrCreateRoom("roomFull1")
				if err != nil {
					t.Fatalf("getOrCreateRoom: %v", err)
				}
				r.mu.Lock()
				for i := 0; i < maxClientsPerRoom; i++ {
					r.clients[newClient()] = struct{}{}
				}
				r.mu.Unlock()
			},
			wantCode: http.StatusServiceUnavailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			if tt.setup != nil {
				tt.setup(t)
			}
			r := httptest.NewRequest(tt.method, tt.target, nil)
			r.RemoteAddr = "192.0.2.1:5000"
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			rec := httptest.NewRecorder()
			handleEvents(rec, r)

			if rec.Code != tt.wantCode {
				t.Errorf("status = %d, want %d (body=%q)", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantAllow != "" {
				if got := rec.Header().Get("Allow"); got != tt.wantAllow {
					t.Errorf("Allow = %q, want %q", got, tt.wantAllow)
				}
			}
		})
	}
}

func TestHandleSend_Errors(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		target      string
		origin      string
		contentType string
		roomAuth    string
		omitAuth    bool
		body        io.Reader
		contentLen  int64
		setup       func(t *testing.T)
		wantCode    int
		wantAllow   string
		check       func(t *testing.T, rec *httptest.ResponseRecorder)
	}{
		{
			name:     "disallowed origin",
			method:   http.MethodPost,
			target:   "/api/send?room=roomAlpha1",
			origin:   "https://evil.example",
			wantCode: http.StatusForbidden,
		},
		{
			name:     "OPTIONS preflight with allowlisted origin",
			method:   http.MethodOptions,
			target:   "/api/send?room=roomAlpha1",
			origin:   "https://app.example",
			setup:    func(_ *testing.T) { allowedOrigins["https://app.example"] = true },
			wantCode: http.StatusNoContent,
			check: func(t *testing.T, rec *httptest.ResponseRecorder) {
				if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "POST, OPTIONS" {
					t.Errorf("Allow-Methods = %q, want POST, OPTIONS", got)
				}
				if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, X-Room-Auth" {
					t.Errorf("Allow-Headers = %q, want Content-Type, X-Room-Auth", got)
				}
				if got := rec.Header().Get("Access-Control-Max-Age"); got != "600" {
					t.Errorf("Max-Age = %q, want 600", got)
				}
				if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example" {
					t.Errorf("Allow-Origin = %q, want https://app.example", got)
				}
			},
		},
		{
			name:      "GET not allowed",
			method:    http.MethodGet,
			target:    "/api/send?room=roomAlpha1",
			wantCode:  http.StatusMethodNotAllowed,
			wantAllow: "POST, OPTIONS",
		},
		{
			name:        "wrong Content-Type",
			method:      http.MethodPost,
			target:      "/api/send?room=roomAlpha1",
			contentType: "text/plain",
			body:        strings.NewReader(`{}`),
			wantCode:    http.StatusUnsupportedMediaType,
		},
		{
			name:     "missing Content-Type",
			method:   http.MethodPost,
			target:   "/api/send?room=roomAlpha1",
			body:     strings.NewReader(`{}`),
			wantCode: http.StatusUnsupportedMediaType,
		},
		{
			name:        "invalid room",
			method:      http.MethodPost,
			target:      "/api/send?room=bad!",
			contentType: "application/json",
			body:        strings.NewReader(`{}`),
			wantCode:    http.StatusBadRequest,
		},
		{
			name:        "missing X-Room-Auth returns 403 before room lookup",
			method:      http.MethodPost,
			target:      "/api/send?room=unknownRoom1",
			contentType: "application/json",
			omitAuth:    true,
			body:        strings.NewReader(`{}`),
			wantCode:    http.StatusForbidden,
		},
		{
			name:        "mismatched X-Room-Auth returns 403",
			method:      http.MethodPost,
			target:      "/api/send?room=roomAlpha1",
			contentType: "application/json",
			roomAuth:    "different-room-auth-token-999999",
			body:        strings.NewReader(`{}`),
			setup: func(t *testing.T) {
				r, err := getOrCreateRoom("roomAlpha1")
				if err != nil {
					t.Fatalf("getOrCreateRoom: %v", err)
				}
				r.verifyOrBindAuth(testRoomAuth)
			},
			wantCode: http.StatusForbidden,
		},
		{
			name:        "unknown room returns 404 and does not create room",
			method:      http.MethodPost,
			target:      "/api/send?room=unknownRoom1",
			contentType: "application/json",
			body:        strings.NewReader(`{}`),
			wantCode:    http.StatusNotFound,
			check: func(t *testing.T, _ *httptest.ResponseRecorder) {
				if lookupRoom("unknownRoom1") != nil {
					t.Error("handleSend must not create unknown rooms")
				}
			},
		},
		{
			name:        "exhausted sendLimiter",
			method:      http.MethodPost,
			target:      "/api/send?room=roomAlpha1",
			contentType: "application/json",
			body:        strings.NewReader(`{"ok":true}`),
			setup: func(t *testing.T) {
				if _, err := getOrCreateRoom("roomAlpha1"); err != nil {
					t.Fatalf("getOrCreateRoom: %v", err)
				}
				for i := 0; i < 120; i++ {
					sendLimiter.allow("192.0.2.1")
				}
			},
			wantCode: http.StatusTooManyRequests,
		},
		{
			name:        "body exceeding maxTextBodySize with unknown ContentLength",
			method:      http.MethodPost,
			target:      "/api/send?room=roomAlpha1",
			contentType: "application/json",
			body:        bytes.NewReader(bytes.Repeat([]byte("a"), maxTextBodySize+10)),
			contentLen:  -1,
			setup: func(t *testing.T) {
				if _, err := getOrCreateRoom("roomAlpha1"); err != nil {
					t.Fatalf("getOrCreateRoom: %v", err)
				}
			},
			wantCode: http.StatusRequestEntityTooLarge,
		},
		{
			name:        "invalid JSON",
			method:      http.MethodPost,
			target:      "/api/send?room=roomAlpha1",
			contentType: "application/json",
			body:        strings.NewReader(`{not-json`),
			setup: func(t *testing.T) {
				if _, err := getOrCreateRoom("roomAlpha1"); err != nil {
					t.Fatalf("getOrCreateRoom: %v", err)
				}
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name:        "second kind=file request rate limited",
			method:      http.MethodPost,
			target:      "/api/send?room=roomAlpha1&kind=file",
			contentType: "application/json",
			body:        strings.NewReader(`{"type":"file-share"}`),
			setup: func(t *testing.T) {
				if _, err := getOrCreateRoom("roomAlpha1"); err != nil {
					t.Fatalf("getOrCreateRoom: %v", err)
				}
				if !fileLimiter.allow("192.0.2.1") {
					t.Fatal("first fileLimiter.allow should succeed")
				}
			},
			wantCode: http.StatusTooManyRequests,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			if tt.setup != nil {
				tt.setup(t)
			}
			r := httptest.NewRequest(tt.method, tt.target, tt.body)
			r.RemoteAddr = "192.0.2.1:5000"
			if tt.contentLen != 0 {
				r.ContentLength = tt.contentLen
			}
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.contentType != "" {
				r.Header.Set("Content-Type", tt.contentType)
			}
			if !tt.omitAuth {
				tok := tt.roomAuth
				if tok == "" {
					tok = testRoomAuth
				}
				r.Header.Set("X-Room-Auth", tok)
			}
			rec := httptest.NewRecorder()
			handleSend(rec, r)

			if rec.Code != tt.wantCode {
				t.Errorf("status = %d, want %d (body=%q)", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantAllow != "" {
				if got := rec.Header().Get("Allow"); got != tt.wantAllow {
					t.Errorf("Allow = %q, want %q", got, tt.wantAllow)
				}
			}
			if tt.check != nil {
				tt.check(t, rec)
			}
		})
	}
}

func readSSEDataLine(t *testing.T, ch <-chan string, label string) string {
	t.Helper()
	select {
	case line, ok := <-ch:
		if !ok {
			t.Fatalf("%s: SSE stream closed unexpectedly", label)
		}
		return line
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: timed out waiting for SSE data line", label)
		return ""
	}
}

func startSSEReader(resp *http.Response) <-chan string {
	ch := make(chan string, 16)
	go func() {
		defer close(ch)
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				ch <- line
			}
		}
	}()
	return ch
}

func TestSSEBroadcastAndLifecycle(t *testing.T) {
	resetGlobals(t)
	srv := httptest.NewServer(newTestMux())

	openSSE := func(room string) (*http.Response, context.CancelFunc, <-chan string) {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events?room="+room, nil)
		if err != nil {
			cancel()
			t.Fatalf("NewRequestWithContext: %v", err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /api/events: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cancel()
			t.Fatalf("GET /api/events status = %d, want 200", resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
			t.Errorf("Content-Type = %q, want text/event-stream", got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
			t.Errorf("X-Accel-Buffering = %q, want no", got)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
		}
		return resp, cancel, startSSEReader(resp)
	}

	respA1, cancelA1, chA1 := openSSE("roomAlpha1")
	respA2, cancelA2, chA2 := openSSE("roomAlpha1")
	respB1, cancelB1, chB1 := openSSE("roomBeta22")

	const wantConnected = `data: {"type":"connected"}`
	if got := readSSEDataLine(t, chA1, "A1"); got != wantConnected {
		t.Fatalf("A1 connected = %q, want %q", got, wantConnected)
	}
	if got := readSSEDataLine(t, chA2, "A2"); got != wantConnected {
		t.Fatalf("A2 connected = %q, want %q", got, wantConnected)
	}
	if got := readSSEDataLine(t, chB1, "B1"); got != wantConnected {
		t.Fatalf("B1 connected = %q, want %q", got, wantConnected)
	}

	// POST indented multi-line JSON with charset parameter.
	postJSON := func(url, body string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest POST: %v", err)
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("X-Room-Auth", testRoomAuth)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", url, err)
		}
		return resp
	}

	indented := "{\n  \"msg\": \"hello\",\n  \"n\": 1\n}"
	sendResp := postJSON(srv.URL+"/api/send?room=roomAlpha1", indented)
	sendBody, err := io.ReadAll(sendResp.Body)
	_ = sendResp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll sendResp: %v", err)
	}
	if sendResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/send status = %d, want 200 (body=%q)", sendResp.StatusCode, string(sendBody))
	}
	if got := sendResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("send Cache-Control = %q, want no-store", got)
	}
	var statusObj map[string]string
	if err := json.Unmarshal(sendBody, &statusObj); err != nil {
		t.Fatalf("unmarshal send response: %v", err)
	}
	if statusObj["status"] != "sent" {
		t.Errorf("status = %q, want sent", statusObj["status"])
	}

	const wantFrame = `data: {"msg":"hello","n":1}`
	if got := readSSEDataLine(t, chA1, "A1"); got != wantFrame {
		t.Errorf("A1 got %q, want %q", got, wantFrame)
	}
	if got := readSSEDataLine(t, chA2, "A2"); got != wantFrame {
		t.Errorf("A2 got %q, want %q", got, wantFrame)
	}
	select {
	case unexpected := <-chB1:
		t.Errorf("B1 (different room) received unexpected frame: %q", unexpected)
	case <-time.After(100 * time.Millisecond):
	}

	// File upload succeeds once, delivers, and second immediate upload is rate-limited.
	fileResp1 := postJSON(srv.URL+"/api/send?room=roomAlpha1&kind=file", `{"type":"file-share"}`)
	_, _ = io.Copy(io.Discard, fileResp1.Body)
	_ = fileResp1.Body.Close()
	if fileResp1.StatusCode != http.StatusOK {
		t.Fatalf("first kind=file status = %d, want 200", fileResp1.StatusCode)
	}
	if got := readSSEDataLine(t, chA1, "A1-file"); got != `data: {"type":"file-share"}` {
		t.Errorf("A1-file got %q, want file-share", got)
	}

	fileResp2 := postJSON(srv.URL+"/api/send?room=roomAlpha1&kind=file", `{"type":"file-share"}`)
	_, _ = io.Copy(io.Discard, fileResp2.Body)
	_ = fileResp2.Body.Close()
	if fileResp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second kind=file status = %d, want 429", fileResp2.StatusCode)
	}

	// Shut down clients and server; verify cleanup of room clients and connPerKey.
	cancelA1()
	cancelA2()
	cancelB1()
	_ = respA1.Body.Close()
	_ = respA2.Body.Close()
	_ = respB1.Body.Close()
	srv.Close()

	if r := lookupRoom("roomAlpha1"); r != nil {
		r.mu.Lock()
		n := len(r.clients)
		r.mu.Unlock()
		if n != 0 {
			t.Errorf("roomAlpha1 clients after close = %d, want 0", n)
		}
	}
	if r := lookupRoom("roomBeta22"); r != nil {
		r.mu.Lock()
		n := len(r.clients)
		r.mu.Unlock()
		if n != 0 {
			t.Errorf("roomBeta22 clients after close = %d, want 0", n)
		}
	}
	connMu.Lock()
	remaining := len(connPerKey)
	connMu.Unlock()
	if remaining != 0 {
		t.Errorf("connPerKey entries after close = %d, want 0", remaining)
	}
}

func TestHandleSend_EvictsSlowClient(t *testing.T) {
	resetGlobals(t)

	room, err := getOrCreateRoom("slowRoom1")
	if err != nil {
		t.Fatalf("getOrCreateRoom: %v", err)
	}
	slow := newClient()
	for i := 0; i < clientBufSize; i++ {
		slow.ch <- []byte("data: {}\n\n")
	}
	room.mu.Lock()
	room.clients[slow] = struct{}{}
	room.mu.Unlock()

	r := httptest.NewRequest(http.MethodPost, "/api/send?room=slowRoom1", strings.NewReader(`{"x":1}`))
	r.RemoteAddr = "192.0.2.1:5000"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Room-Auth", testRoomAuth)
	rec := httptest.NewRecorder()
	handleSend(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	select {
	case <-slow.done:
	default:
		t.Fatal("expected slow client done channel to be closed")
	}
}
