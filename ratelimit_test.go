package main

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestLimiter_Allow(t *testing.T) {
	t.Parallel()

	t.Run("burst allowance and exhaustion", func(t *testing.T) {
		t.Parallel()
		l := newLimiter(2, time.Second)
		if !l.allow("1.2.3.4") {
			t.Fatal("first request should be allowed")
		}
		if !l.allow("1.2.3.4") {
			t.Fatal("second request should be allowed")
		}
		if l.allow("1.2.3.4") {
			t.Fatal("third request should be rate limited")
		}
	})

	t.Run("deterministic refill", func(t *testing.T) {
		t.Parallel()
		l := newLimiter(1, 10*time.Second)
		if !l.allow("1.2.3.4") {
			t.Fatal("initial request should be allowed")
		}
		if l.allow("1.2.3.4") {
			t.Fatal("immediate second request should be denied")
		}

		// Shift last backward to simulate 10s passing without sleeping.
		l.mu.Lock()
		l.m["1.2.3.4"].last = l.m["1.2.3.4"].last.Add(-10 * time.Second)
		l.mu.Unlock()

		if !l.allow("1.2.3.4") {
			t.Fatal("request after refill window should be allowed")
		}
	})

	t.Run("independent keys", func(t *testing.T) {
		t.Parallel()
		l := newLimiter(1, time.Minute)
		if !l.allow("1.1.1.1") {
			t.Fatal("key1 should be allowed")
		}
		if l.allow("1.1.1.1") {
			t.Fatal("key1 second request should be denied")
		}
		if !l.allow("2.2.2.2") {
			t.Fatal("key2 should be independent and allowed")
		}
	})

	t.Run("maxTrackedIPs fails closed when depleted", func(t *testing.T) {
		t.Parallel()
		l := newLimiter(1, time.Hour)
		now := time.Now()
		l.mu.Lock()
		for i := 0; i < maxTrackedIPs; i++ {
			l.m[fmt.Sprintf("k%d", i)] = &bucket{tokens: 0, last: now}
		}
		l.mu.Unlock()

		if l.allow("new-client") {
			t.Fatal("expected fail-closed denial when tracked IP map is full of depleted buckets")
		}
	})

	t.Run("maxTrackedIPs succeeds after gc evicts refilled buckets", func(t *testing.T) {
		t.Parallel()
		l := newLimiter(1, time.Second)
		old := time.Now().Add(-5 * time.Second)
		l.mu.Lock()
		for i := 0; i < maxTrackedIPs; i++ {
			l.m[fmt.Sprintf("k%d", i)] = &bucket{tokens: 0, last: old}
		}
		l.mu.Unlock()

		if !l.allow("new-client") {
			t.Fatal("expected allow to succeed after gcLocked evicts fully refilled buckets")
		}
	})
}

func TestLimiter_GC(t *testing.T) {
	t.Parallel()

	l := newLimiter(2, 10*time.Second)
	now := time.Now()
	l.mu.Lock()
	l.m["refilled"] = &bucket{tokens: 1, last: now.Add(-10 * time.Second)}
	l.m["depleted"] = &bucket{tokens: 0, last: now}
	l.mu.Unlock()

	l.gc()

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.m["refilled"]; ok {
		t.Error("expected refilled bucket to be evicted")
	}
	if _, ok := l.m["depleted"]; !ok {
		t.Error("expected depleted bucket to remain")
	}
}

func TestGcLimiters_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		gcLimiters(ctx)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("gcLimiters did not exit promptly after context cancellation")
	}
}

func TestAcquireReleaseConn(t *testing.T) {
	resetGlobals(t)

	for i := 0; i < maxSSEPerIP; i++ {
		if !acquireConn("10.0.0.1") {
			t.Fatalf("acquireConn %d/%d should succeed", i+1, maxSSEPerIP)
		}
	}
	if acquireConn("10.0.0.1") {
		t.Fatal("expected acquireConn beyond maxSSEPerIP to fail")
	}
	if !acquireConn("10.0.0.2") {
		t.Fatal("independent key should still be allowed")
	}

	for i := 0; i < maxSSEPerIP; i++ {
		releaseConn("10.0.0.1")
	}
	connMu.Lock()
	_, exists := connPerKey["10.0.0.1"]
	connMu.Unlock()
	if exists {
		t.Error("expected connPerKey entry to be deleted once count reaches 0")
	}

	// Releasing an unknown key must be a safe no-op.
	releaseConn("unknown-key")
	connMu.Lock()
	_, unknownExists := connPerKey["unknown-key"]
	connMu.Unlock()
	if unknownExists {
		t.Error("expected releasing unknown key not to create an entry")
	}
}
