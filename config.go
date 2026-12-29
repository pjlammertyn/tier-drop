package main

import (
	"log"
	"log/slog"
	"net"
	"os"
	"strings"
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
	slog.Info("configuration loaded",
		"allowed_origins", len(allowedOrigins),
		"trusted_proxies", len(trustedProxies),
	)
}
