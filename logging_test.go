package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseLogLevel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		raw    string
		want   slog.Level
		wantOK bool
	}{
		{name: "empty defaults to info", raw: "", want: slog.LevelInfo, wantOK: true},
		{name: "debug lowercase", raw: "debug", want: slog.LevelDebug, wantOK: true},
		{name: "INFO uppercase with spaces", raw: "  INFO  ", want: slog.LevelInfo, wantOK: true},
		{name: "warn", raw: "warn", want: slog.LevelWarn, wantOK: true},
		{name: "warning alias", raw: "warning", want: slog.LevelWarn, wantOK: true},
		{name: "error", raw: "error", want: slog.LevelError, wantOK: true},
		{name: "invalid falls back to info", raw: "verbose", want: slog.LevelInfo, wantOK: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseLogLevel(tt.raw)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("parseLogLevel(%q) = (%v, %v), want (%v, %v)", tt.raw, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestNewLogger(t *testing.T) {
	t.Parallel()

	t.Run("text format", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger, format, ok := newLogger(&buf, slog.LevelInfo, "text")
		if format != "text" || !ok {
			t.Fatalf("newLogger text = (%q, %v), want (text, true)", format, ok)
		}
		logger.Info("hello", "k", "v")
		out := buf.String()
		if !strings.Contains(out, "msg=hello") || !strings.Contains(out, "k=v") {
			t.Errorf("unexpected text log output: %q", out)
		}
	})

	t.Run("json format", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger, format, ok := newLogger(&buf, slog.LevelDebug, "JSON")
		if format != "json" || !ok {
			t.Fatalf("newLogger json = (%q, %v), want (json, true)", format, ok)
		}
		logger.Debug("hello", "n", 42)
		var parsed map[string]any
		if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid json log output %q: %v", buf.String(), err)
		}
		if parsed["msg"] != "hello" || parsed["level"] != "DEBUG" {
			t.Errorf("unexpected json fields: %v", parsed)
		}
	})

	t.Run("invalid format falls back to text", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		_, format, ok := newLogger(&buf, slog.LevelInfo, "xml")
		if format != "text" || ok {
			t.Fatalf("newLogger xml = (%q, %v), want (text, false)", format, ok)
		}
	})
}

func TestInitLogger(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	t.Run("valid env vars", func(t *testing.T) {
		t.Setenv("LOG_LEVEL", "debug")
		t.Setenv("LOG_FORMAT", "json")
		level, format := initLogger()
		if level != slog.LevelDebug || format != "json" {
			t.Errorf("initLogger() = (%v, %q), want (DEBUG, json)", level, format)
		}
	})

	t.Run("invalid env vars fall back safely", func(t *testing.T) {
		t.Setenv("LOG_LEVEL", "noisy")
		t.Setenv("LOG_FORMAT", "yaml")
		level, format := initLogger()
		if level != slog.LevelInfo || format != "text" {
			t.Errorf("initLogger() = (%v, %q), want (INFO, text)", level, format)
		}
	})
}

func TestSanitizeLogValue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "strips CRLF and control chars", input: "  foo\r\nbar\t\x00\x1fbaz\x7f  ", want: "foo  bar   baz"},
		{name: "leaves clean string unchanged", input: "https://app.example", want: "https://app.example"},
		{name: "truncates over 128 chars", input: strings.Repeat("a", 150), want: strings.Repeat("a", 128) + "..."},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := sanitizeLogValue(tt.input); got != tt.want {
				t.Errorf("sanitizeLogValue() = %q (len %d), want %q (len %d)", got, len(got), tt.want, len(tt.want))
			}
		})
	}
}

func TestRoomTag(t *testing.T) {
	t.Parallel()

	if got := roomTag("roomAlpha12345"); got != "roomAlph..." {
		t.Errorf("roomTag(valid) = %q, want roomAlph...", got)
	}
	if got := roomTag("short"); got != "<invalid>" {
		t.Errorf("roomTag(short) = %q, want <invalid>", got)
	}
	if got := roomTag("bad/roomname"); got != "<invalid>" {
		t.Errorf("roomTag(bad) = %q, want <invalid>", got)
	}
}

func TestRequestLogger(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	var buf bytes.Buffer
	logger, _, _ := newLogger(&buf, slog.LevelDebug, "json")
	slog.SetDefault(logger)

	flushed := false
	handler := requestLogger(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fail") == "1" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		rc := http.NewResponseController(w)
		if err := rc.Flush(); err != nil {
			t.Errorf("ResponseController.Flush() via statusRecorder failed: %v", err)
			return
		}
		flushed = true
		w.WriteHeader(http.StatusOK)
	}))

	// 200 OK request logs at DEBUG, omits raw query string, and supports Flush().
	req200 := httptest.NewRequest(http.MethodGet, "/api/events?room=secretRoomName123", nil)
	req200.RemoteAddr = "203.0.113.10:1234"
	rec200 := httptest.NewRecorder()
	handler.ServeHTTP(rec200, req200)

	if !flushed {
		t.Fatal("expected ResponseController.Flush() to succeed")
	}
	out200 := buf.String()
	if strings.Contains(out200, "secretRoomName123") {
		t.Errorf("request log leaked raw query string: %s", out200)
	}
	if !strings.Contains(out200, `"level":"DEBUG"`) || !strings.Contains(out200, `"path":"/api/events"`) || !strings.Contains(out200, `"status":200`) {
		t.Errorf("unexpected 200 log line: %s", out200)
	}

	// 500 Internal Server Error logs at ERROR.
	buf.Reset()
	req500 := httptest.NewRequest(http.MethodGet, "/api/send?fail=1&room=secretRoomName123", nil)
	req500.RemoteAddr = "203.0.113.10:1234"
	rec500 := httptest.NewRecorder()
	handler.ServeHTTP(rec500, req500)

	out500 := buf.String()
	if strings.Contains(out500, "secretRoomName123") {
		t.Errorf("request log leaked raw query string on 500: %s", out500)
	}
	if !strings.Contains(out500, `"level":"ERROR"`) || !strings.Contains(out500, `"status":500`) {
		t.Errorf("unexpected 500 log line: %s", out500)
	}
}
