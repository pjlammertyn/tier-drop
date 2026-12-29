package main

import (
	"testing"
)

func TestLoadConfig(t *testing.T) {
	tests := []struct {
		name        string
		originsEnv  string
		proxiesEnv  string
		wantOrigins map[string]bool
		wantProxies []string
	}{
		{
			name:        "empty environment",
			originsEnv:  "",
			proxiesEnv:  "",
			wantOrigins: map[string]bool{},
			wantProxies: nil,
		},
		{
			name:       "comma-separated allowed origins with spaces and empties",
			originsEnv: " https://a.example , , https://b.example,   ",
			proxiesEnv: "",
			wantOrigins: map[string]bool{
				"https://a.example": true,
				"https://b.example": true,
			},
			wantProxies: nil,
		},
		{
			name:        "IPv4 and IPv6 trusted proxies with spaces and empties",
			originsEnv:  "",
			proxiesEnv:  " 10.0.0.0/8 , , 192.168.1.1/32, 2001:db8::/32 ",
			wantOrigins: map[string]bool{},
			wantProxies: []string{"10.0.0.0/8", "192.168.1.1/32", "2001:db8::/32"},
		},
		{
			name:       "combined origins and proxies",
			originsEnv: "https://app.example,http://localhost:3000",
			proxiesEnv: "127.0.0.1/32,::1/128",
			wantOrigins: map[string]bool{
				"https://app.example":   true,
				"http://localhost:3000": true,
			},
			wantProxies: []string{"127.0.0.1/32", "::1/128"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetGlobals(t)
			t.Setenv("ALLOWED_ORIGINS", tt.originsEnv)
			t.Setenv("TRUSTED_PROXIES", tt.proxiesEnv)

			loadConfig()

			if len(allowedOrigins) != len(tt.wantOrigins) {
				t.Fatalf("allowedOrigins len = %d, want %d (%v)", len(allowedOrigins), len(tt.wantOrigins), allowedOrigins)
			}
			for origin, want := range tt.wantOrigins {
				if allowedOrigins[origin] != want {
					t.Errorf("allowedOrigins[%q] = %v, want %v", origin, allowedOrigins[origin], want)
				}
			}

			if len(trustedProxies) != len(tt.wantProxies) {
				t.Fatalf("trustedProxies len = %d, want %d (%v)", len(trustedProxies), len(tt.wantProxies), trustedProxies)
			}
			for i, wantCIDR := range tt.wantProxies {
				if got := trustedProxies[i].String(); got != wantCIDR {
					t.Errorf("trustedProxies[%d] = %q, want %q", i, got, wantCIDR)
				}
			}
		})
	}
}
