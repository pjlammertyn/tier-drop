package main

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const maxLogValueLen = 128

func parseLogLevel(raw string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, true
	case "", "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

func newLogger(w io.Writer, level slog.Level, format string) (*slog.Logger, string, bool) {
	opts := &slog.HandlerOptions{Level: level}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), "json", true
	case "", "text":
		return slog.New(slog.NewTextHandler(w, opts)), "text", true
	default:
		return slog.New(slog.NewTextHandler(w, opts)), "text", false
	}
}

func initLogger() (slog.Level, string) {
	rawLevel := os.Getenv("LOG_LEVEL")
	level, levelOK := parseLogLevel(rawLevel)

	rawFormat := os.Getenv("LOG_FORMAT")
	logger, format, formatOK := newLogger(os.Stdout, level, rawFormat)
	slog.SetDefault(logger)

	if !levelOK {
		slog.Warn("invalid LOG_LEVEL; defaulting to info", "value", sanitizeLogValue(rawLevel))
	}
	if !formatOK {
		slog.Warn("invalid LOG_FORMAT; defaulting to text", "value", sanitizeLogValue(rawFormat))
	}
	return level, format
}

// sanitizeLogValue strips control characters and caps length to prevent log injection.
func sanitizeLogValue(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), maxLogValueLen))
	count := 0
	truncated := false
	for _, r := range s {
		if count >= maxLogValueLen {
			truncated = true
			break
		}
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
	}
	out := strings.TrimSpace(b.String())
	if truncated {
		return out + "..."
	}
	return out
}

// roomTag logs only a short prefix of valid room IDs to preserve zero-knowledge hygiene.
func roomTag(name string) string {
	if !roomNameRe.MatchString(name) {
		return "<invalid>"
	}
	return name[:8] + "..."
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.NewResponseController access Flush and SetWriteDeadline for SSE.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sr, r)

		level := slog.LevelDebug
		if sr.status >= http.StatusInternalServerError {
			level = slog.LevelError
		}
		slog.Log(r.Context(), level, "http request",
			"method", r.Method,
			"path", sanitizeLogValue(r.URL.Path),
			"status", sr.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"client", clientKey(r),
		)
	})
}
