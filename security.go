package main

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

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
// peer is a trusted proxy, the last untrusted X-Forwarded-For entry across all
// header lines. IPv6 addresses are collapsed to their /64 so one host can't mint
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
		if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
			xff := strings.Join(vals, ",")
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
// trusted reverse proxy whose last X-Forwarded-Proto entry is "https".
func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && isTrustedProxy(ip) {
		if vals := r.Header.Values("X-Forwarded-Proto"); len(vals) > 0 {
			parts := strings.Split(strings.Join(vals, ","), ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if p := strings.TrimSpace(parts[i]); p != "" {
					return strings.EqualFold(p, "https")
				}
			}
		}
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
	if u, err := url.Parse(origin); err == nil &&
		(u.Scheme == "http" || u.Scheme == "https") &&
		u.Host == r.Host &&
		u.Path == "" &&
		u.RawQuery == "" &&
		u.Fragment == "" &&
		u.User == nil {
		if isHTTPS(r) && u.Scheme != "https" {
			return false
		}
		return true // same-origin
	}
	return false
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
		_ = f.Close()
		return nil, err
	}
	if st.IsDir() {
		idx, err := n.fs.Open(strings.TrimSuffix(name, "/") + "/index.html")
		if err != nil {
			_ = f.Close()
			return nil, os.ErrNotExist
		}
		_ = idx.Close()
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
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		// Prevent leaking navigation origin or path context across requests.
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
