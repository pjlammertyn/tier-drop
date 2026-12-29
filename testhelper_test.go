package main

import (
	"net"
	"net/http"
	"testing"
	"time"
)

func clearGlobals() {
	allowedOrigins = map[string]bool{}
	trustedProxies = nil

	roomsMu.Lock()
	rooms = make(map[[32]byte]*Room)
	roomsMu.Unlock()

	connMu.Lock()
	connPerKey = make(map[string]int)
	connMu.Unlock()

	sendLimiter.mu.Lock()
	sendLimiter.m = make(map[string]*bucket)
	sendLimiter.burst = 120
	sendLimiter.rate = 120 / time.Second.Seconds()
	sendLimiter.mu.Unlock()

	fileLimiter.mu.Lock()
	fileLimiter.m = make(map[string]*bucket)
	fileLimiter.burst = 1
	fileLimiter.rate = 1 / (20 * time.Second).Seconds()
	fileLimiter.mu.Unlock()

	sseLimiter.mu.Lock()
	sseLimiter.m = make(map[string]*bucket)
	sseLimiter.burst = 10
	sseLimiter.rate = 10 / time.Minute.Seconds()
	sseLimiter.mu.Unlock()

	for {
		select {
		case <-fileUploadSem:
		default:
			return
		}
	}
}

func resetGlobals(t *testing.T) {
	t.Helper()
	clearGlobals()
	t.Cleanup(clearGlobals)
}

func mustParseCIDR(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("net.ParseCIDR(%q): %v", cidr, err)
	}
	return n
}

func newTestMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/events", handleEvents)
	mux.HandleFunc("/api/send", handleSend)
	return secureHeaders(requestLogger(mux))
}
