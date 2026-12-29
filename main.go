package main

// Hardened SSE relay (Tier-Drop-style signalling).
//
// Requires Go 1.21+ (builtin min, log/slog, http.NewResponseController, http.MaxBytesError).
//
// Environment variables (all optional):
//   ADDR             listen address                       (default ":8080")
//   ALLOWED_ORIGINS  comma-separated exact origins for CORS (default: none, same-origin only)
//   TRUSTED_PROXIES  comma-separated CIDRs of reverse proxies whose last
//                    X-Forwarded-For entry may be trusted   (default: none)
//   LOG_LEVEL        debug|info|warn|error                  (default: "info")
//   LOG_FORMAT       text|json                              (default: "text")

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	logLevel, logFormat := initLogger()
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
		Handler:           secureHeaders(requestLogger(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      0, // SSE; per-write deadlines are set in handleEvents
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}

	go func() {
		<-sigCtx.Done()
		slog.Info("shutdown signal received, draining connections", "timeout", "10s")
		cancelBase()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			slog.Error("graceful shutdown failed", "error", err)
			return
		}
		slog.Info("server shutdown complete")
	}()

	slog.Info("relay listening on configured address",
		"addr", addr,
		"log_level", logLevel.String(),
		"log_format", logFormat,
		"max_rooms", maxRooms,
		"max_clients_per_room", maxClientsPerRoom,
		"max_sse_per_ip", maxSSEPerIP,
	)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server exited with error", "error", err)
		os.Exit(1)
	}
}
