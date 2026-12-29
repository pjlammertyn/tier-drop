package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestIsTrustedProxy(t *testing.T) {
	tests := []struct {
		name    string
		proxies []string
		ip      string
		want    bool
	}{
		{
			name:    "empty proxy list",
			proxies: nil,
			ip:      "10.0.0.1",
			want:    false,
		},
		{
			name:    "matching IPv4 CIDR",
			proxies: []string{"10.0.0.0/8", "192.168.0.0/16"},
			ip:      "10.2.3.4",
			want:    true,
		},
		{
			name:    "non-matching IPv4",
			proxies: []string{"10.0.0.0/8"},
			ip:      "11.0.0.1",
			want:    false,
		},
		{
			name:    "matching IPv6 CIDR",
			proxies: []string{"2001:db8::/32"},
			ip:      "2001:db8:abcd::1",
			want:    true,
		},
		{
			name:    "non-matching IPv6",
			proxies: []string{"2001:db8::/32"},
			ip:      "2001:db9::1",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			for _, cidr := range tt.proxies {
				trustedProxies = append(trustedProxies, mustParseCIDR(t, cidr))
			}
			got := isTrustedProxy(net.ParseIP(tt.ip))
			if got != tt.want {
				t.Errorf("isTrustedProxy(%q) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestClientKey(t *testing.T) {
	tests := []struct {
		name       string
		proxies    []string
		remoteAddr string
		xff        string
		xffHeaders []string
		want       string
	}{
		{
			name:       "direct IPv4 ignores spoofed XFF",
			remoteAddr: "203.0.113.5:12345",
			xff:        "1.2.3.4",
			want:       "203.0.113.5",
		},
		{
			name:       "IPv6 collapses to /64",
			remoteAddr: "[2001:db8:1234:5678::1]:443",
			want:       "2001:db8:1234:5678::",
		},
		{
			name:       "different IPv6 in same /64 shares key",
			remoteAddr: "[2001:db8:1234:5678:ffff:eeee:dddd:cccc]:443",
			want:       "2001:db8:1234:5678::",
		},
		{
			name:       "different IPv6 /64 produces different key",
			remoteAddr: "[2001:db8:1234:5679::1]:443",
			want:       "2001:db8:1234:5679::",
		},
		{
			name:       "RemoteAddr without port",
			remoteAddr: "198.51.100.7",
			want:       "198.51.100.7",
		},
		{
			name:       "unparseable RemoteAddr returned as-is",
			remoteAddr: "pipe-client",
			want:       "pipe-client",
		},
		{
			name:       "trusted proxy uses last XFF entry",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:8080",
			xff:        "198.51.100.10",
			want:       "198.51.100.10",
		},
		{
			name:       "trusted proxy skips trusted hops right-to-left",
			proxies:    []string{"10.0.0.0/8", "172.16.0.0/12"},
			remoteAddr: "10.0.0.1:8080",
			xff:        "9.9.9.9, 198.51.100.20, 172.16.0.5",
			want:       "198.51.100.20",
		},
		{
			name:       "trusted proxy invalid XFF stops safely",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:8080",
			xff:        "198.51.100.20, not-an-ip",
			want:       "10.0.0.1",
		},
		{
			name:       "trusted proxy forwarding IPv6 collapses to /64",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:8080",
			xff:        "2001:db8:aaaa:bbbb:1::99",
			want:       "2001:db8:aaaa:bbbb::",
		},
		{
			name:       "trusted proxy joins multiple X-Forwarded-For header lines",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:8080",
			xffHeaders: []string{"1.2.3.4", "198.51.100.77"},
			want:       "198.51.100.77",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			for _, cidr := range tt.proxies {
				trustedProxies = append(trustedProxies, mustParseCIDR(t, cidr))
			}
			r := httptest.NewRequest(http.MethodGet, "/api/events", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			for _, h := range tt.xffHeaders {
				r.Header.Add("X-Forwarded-For", h)
			}
			if got := clientKey(r); got != tt.want {
				t.Errorf("clientKey() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIsHTTPS(t *testing.T) {
	tests := []struct {
		name         string
		proxies      []string
		remoteAddr   string
		withTLS      bool
		proto        string
		protoHeaders []string
		want         bool
	}{
		{
			name:       "direct TLS",
			remoteAddr: "203.0.113.1:1234",
			withTLS:    true,
			want:       true,
		},
		{
			name:       "plain HTTP",
			remoteAddr: "203.0.113.1:1234",
			want:       false,
		},
		{
			name:       "untrusted peer with X-Forwarded-Proto https",
			remoteAddr: "203.0.113.1:1234",
			proto:      "https",
			want:       false,
		},
		{
			name:       "trusted proxy with lowercase https",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:1234",
			proto:      "https",
			want:       true,
		},
		{
			name:       "trusted proxy with uppercase HTTPS and spaces",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:1234",
			proto:      "  HTTPS  ",
			want:       true,
		},
		{
			name:       "trusted proxy with http",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1:1234",
			proto:      "http",
			want:       false,
		},
		{
			name:       "trusted proxy RemoteAddr without port",
			proxies:    []string{"10.0.0.0/8"},
			remoteAddr: "10.0.0.1",
			proto:      "https",
			want:       true,
		},
		{
			name:         "trusted proxy uses last X-Forwarded-Proto header line",
			proxies:      []string{"10.0.0.0/8"},
			remoteAddr:   "10.0.0.1:1234",
			protoHeaders: []string{"https", "http"},
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			for _, cidr := range tt.proxies {
				trustedProxies = append(trustedProxies, mustParseCIDR(t, cidr))
			}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.withTLS {
				r.TLS = &tls.ConnectionState{}
			}
			if tt.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			for _, h := range tt.protoHeaders {
				r.Header.Add("X-Forwarded-Proto", h)
			}
			if got := isHTTPS(r); got != tt.want {
				t.Errorf("isHTTPS() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckOrigin(t *testing.T) {
	tests := []struct {
		name         string
		allowed      []string
		host         string
		origin       string
		secFetchSite string
		withTLS      bool
		want         bool
		wantACAO     string
		wantVary     string
	}{
		{
			name: "missing Origin and Sec-Fetch-Site",
			host: "example.com",
			want: true,
		},
		{
			name:         "missing Origin with same-origin Sec-Fetch-Site",
			host:         "example.com",
			secFetchSite: "same-origin",
			want:         true,
		},
		{
			name:         "missing Origin with none Sec-Fetch-Site",
			host:         "example.com",
			secFetchSite: "none",
			want:         true,
		},
		{
			name:         "missing Origin with cross-site Sec-Fetch-Site",
			host:         "example.com",
			secFetchSite: "cross-site",
			want:         false,
		},
		{
			name:         "missing Origin with same-site Sec-Fetch-Site",
			host:         "example.com",
			secFetchSite: "same-site",
			want:         false,
		},
		{
			name:     "allowlisted cross-origin sets CORS headers",
			allowed:  []string{"https://app.example"},
			host:     "relay.example",
			origin:   "https://app.example",
			want:     true,
			wantACAO: "https://app.example",
			wantVary: "Origin",
		},
		{
			name:   "unlisted cross-origin rejected",
			host:   "relay.example",
			origin: "https://evil.example",
			want:   false,
		},
		{
			name:   "same-origin HTTP on HTTP",
			host:   "example.com:8080",
			origin: "http://example.com:8080",
			want:   true,
		},
		{
			name:    "same-origin HTTPS on HTTPS",
			host:    "example.com",
			origin:  "https://example.com",
			withTLS: true,
			want:    true,
		},
		{
			name:    "http origin on HTTPS request rejected",
			host:    "example.com",
			origin:  "http://example.com",
			withTLS: true,
			want:    false,
		},
		{
			name:   "non-http scheme rejected",
			host:   "example.com",
			origin: "ftp://example.com",
			want:   false,
		},
		{
			name:   "malformed origin rejected",
			host:   "example.com",
			origin: "://bad",
			want:   false,
		},
		{
			name:   "same-origin with path rejected",
			host:   "example.com",
			origin: "http://example.com/evil",
			want:   false,
		},
		{
			name:   "same-origin with userinfo rejected",
			host:   "example.com",
			origin: "http://user@example.com",
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			for _, o := range tt.allowed {
				allowedOrigins[o] = true
			}
			r := httptest.NewRequest(http.MethodGet, "/api/events", nil)
			r.Host = tt.host
			if tt.withTLS {
				r.TLS = &tls.ConnectionState{}
			}
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.secFetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			rec := httptest.NewRecorder()

			got := checkOrigin(rec, r)
			if got != tt.want {
				t.Errorf("checkOrigin() = %v, want %v", got, tt.want)
			}
			if gotACAO := rec.Header().Get("Access-Control-Allow-Origin"); gotACAO != tt.wantACAO {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q", gotACAO, tt.wantACAO)
			}
			if gotVary := rec.Header().Get("Vary"); gotVary != tt.wantVary {
				t.Errorf("Vary = %q, want %q", gotVary, tt.wantVary)
			}
		})
	}
}

func TestNoListFS_Open(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>hi</h1>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}

	fs := noListFS{fs: http.Dir(dir)}

	t.Run("opens regular file", func(t *testing.T) {
		t.Parallel()
		f, err := fs.Open("/hello.txt")
		if err != nil {
			t.Fatalf("Open(/hello.txt) error = %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	})

	t.Run("opens directory containing index.html", func(t *testing.T) {
		t.Parallel()
		f, err := fs.Open("/")
		if err != nil {
			t.Fatalf("Open(/) error = %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	})

	t.Run("rejects directory without index.html", func(t *testing.T) {
		t.Parallel()
		f, err := fs.Open("/subdir")
		if f != nil {
			_ = f.Close()
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open(/subdir) error = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("file server status codes", func(t *testing.T) {
		t.Parallel()
		handler := http.FileServer(fs)
		cases := []struct {
			path string
			want int
		}{
			{path: "/", want: http.StatusOK},
			{path: "/hello.txt", want: http.StatusOK},
			{path: "/subdir/", want: http.StatusNotFound},
			{path: "/missing", want: http.StatusNotFound},
		}
		for _, tc := range cases {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("GET %s status = %d, want %d", tc.path, rec.Code, tc.want)
			}
			_, _ = io.Copy(io.Discard, rec.Body)
		}
	})
}

func TestSecureHeaders(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := secureHeaders(inner)

	wantHeaders := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Permissions-Policy":           "camera=(), microphone=(), geolocation=()",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Referrer-Policy":              "no-referrer",
		"Content-Security-Policy":      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
	}

	t.Run("plain HTTP omits HSTS", func(t *testing.T) {
		resetGlobals(t)
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		for k, want := range wantHeaders {
			if got := rec.Header().Get(k); got != want {
				t.Errorf("header %s = %q, want %q", k, got, want)
			}
		}
		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Errorf("expected empty HSTS on HTTP, got %q", got)
		}
	})

	t.Run("direct TLS sets HSTS", func(t *testing.T) {
		resetGlobals(t)
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if got, want := rec.Header().Get("Strict-Transport-Security"), "max-age=63072000; includeSubDomains"; got != want {
			t.Errorf("HSTS = %q, want %q", got, want)
		}
	})

	t.Run("trusted proxy HTTPS sets HSTS", func(t *testing.T) {
		resetGlobals(t)
		trustedProxies = append(trustedProxies, mustParseCIDR(t, "10.0.0.0/8"))
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "10.0.0.2:443"
		r.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if got, want := rec.Header().Get("Strict-Transport-Security"), "max-age=63072000; includeSubDomains"; got != want {
			t.Errorf("HSTS = %q, want %q", got, want)
		}
	})
}
