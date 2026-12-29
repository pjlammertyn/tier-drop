package main

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Rate limiting (real token bucket, one mutex, pruned)
// ---------------------------------------------------------------------------

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	m     map[string]*bucket
	burst float64
	rate  float64 // tokens per second
}

func newLimiter(burst int, per time.Duration) *limiter {
	return &limiter{
		m:     make(map[string]*bucket),
		burst: float64(burst),
		rate:  float64(burst) / per.Seconds(),
	}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= maxTrackedIPs {
			l.gcLocked(now)
			if len(l.m) >= maxTrackedIPs {
				slog.Warn("rate limiter table full; failing closed", "tracked_ips", len(l.m))
				return false // fail closed if still full after GC
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// gc drops buckets that have fully refilled (i.e. are indistinguishable from new).
func (l *limiter) gc() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(time.Now())
}

func (l *limiter) prune() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pruneLocked(time.Now())
}

func (l *limiter) gcLocked(now time.Time) {
	_ = l.pruneLocked(now)
}

func (l *limiter) pruneLocked(now time.Time) int {
	evicted := 0
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.m, k)
			evicted++
		}
	}
	return evicted
}

var (
	sendLimiter   = newLimiter(120, time.Second)
	fileLimiter   = newLimiter(1, 20*time.Second) // 1 file per 20 seconds
	sseLimiter    = newLimiter(10, time.Minute)
	fileUploadSem = make(chan struct{}, 8) // cap concurrent large file body allocations
)

func gcLimiters(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Debug("rate limiter gc stopped")
			return
		case <-t.C:
			sendEvicted := sendLimiter.prune()
			fileEvicted := fileLimiter.prune()
			sseEvicted := sseLimiter.prune()
			if sendEvicted+fileEvicted+sseEvicted > 0 {
				slog.Debug("pruned rate limiter buckets",
					"send_evicted", sendEvicted,
					"file_evicted", fileEvicted,
					"sse_evicted", sseEvicted,
				)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Concurrent SSE connections per IP
// ---------------------------------------------------------------------------

var (
	connMu     sync.Mutex
	connPerKey = make(map[string]int)
)

func acquireConn(key string) bool {
	connMu.Lock()
	defer connMu.Unlock()
	if connPerKey[key] >= maxSSEPerIP {
		return false
	}
	connPerKey[key]++
	return true
}

func releaseConn(key string) {
	connMu.Lock()
	defer connMu.Unlock()
	if connPerKey[key] <= 1 {
		delete(connPerKey, key)
	} else {
		connPerKey[key]--
	}
}
