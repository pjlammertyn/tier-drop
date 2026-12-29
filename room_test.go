package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRoomNameRe(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "min length 8", input: "abcd1234", want: true},
		{name: "max length 64", input: strings.Repeat("a", 64), want: true},
		{name: "mixed chars with underscore and hyphen", input: "Room_Name-09", want: true},
		{name: "empty", input: "", want: false},
		{name: "too short 7", input: "abcd123", want: false},
		{name: "too long 65", input: strings.Repeat("a", 65), want: false},
		{name: "contains slash", input: "room/name", want: false},
		{name: "contains dot", input: "room.name", want: false},
		{name: "contains space", input: "room name", want: false},
		{name: "contains at", input: "room@name", want: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := roomNameRe.MatchString(tt.input); got != tt.want {
				t.Errorf("roomNameRe.MatchString(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestClient_Kick(t *testing.T) {
	t.Parallel()

	c := newClient()
	c.kick()
	c.kick() // idempotent; must not panic

	select {
	case <-c.done:
	default:
		t.Fatal("expected c.done to be closed after kick")
	}
}

func TestClient_EnqueueDequeueByteCap(t *testing.T) {
	t.Parallel()

	c := newClient()
	bigFrame := make([]byte, maxClientQueuedBytes/2+1)
	if !c.enqueue(bigFrame) {
		t.Fatal("first frame under byte cap should enqueue")
	}
	if c.enqueue(bigFrame) {
		t.Fatal("second frame exceeding maxClientQueuedBytes should be rejected")
	}
	select {
	case <-c.done:
	default:
		t.Fatal("expected client to be kicked when queued byte cap is exceeded")
	}

	got := <-c.ch
	c.dequeue(got)
	if n := c.queuedBytes.Load(); n != 0 {
		t.Fatalf("queuedBytes after dequeue = %d, want 0", n)
	}
}

func TestCompositeRoomKey(t *testing.T) {
	t.Parallel()

	k1 := compositeRoomKey("roomAlpha1", "token-alpha-123456")
	k2 := compositeRoomKey("roomAlpha1", "token-alpha-123456")
	if k1 != k2 {
		t.Fatal("compositeRoomKey must be deterministic")
	}
	if k1 == compositeRoomKey("roomBeta22", "token-alpha-123456") {
		t.Fatal("compositeRoomKey must depend on roomName")
	}
	if k1 == compositeRoomKey("roomAlpha1", "token-wrong-123456") {
		t.Fatal("compositeRoomKey must depend on roomAuth")
	}
	if compositeRoomKey("ab", "c") == compositeRoomKey("a", "bc") {
		t.Fatal("compositeRoomKey must prevent concatenation collisions")
	}
}

func TestGetOrCreateRoom(t *testing.T) {
	t.Run("creates and reuses room", func(t *testing.T) {
		resetGlobals(t)
		key := compositeRoomKey("roomOne1", "auth-token-123456")
		r1, err := getOrCreateRoom(key, roomTag("roomOne1"))
		if err != nil {
			t.Fatalf("getOrCreateRoom first call error = %v", err)
		}
		if r1 == nil {
			t.Fatal("expected non-nil room")
		}
		r2, err := getOrCreateRoom(key, roomTag("roomOne1"))
		if err != nil {
			t.Fatalf("getOrCreateRoom second call error = %v", err)
		}
		if r1 != r2 {
			t.Fatal("expected same *Room pointer on repeat call")
		}
	})

	t.Run("evicts oldest empty room when at maxRooms", func(t *testing.T) {
		resetGlobals(t)
		base := time.Now().Add(-10 * time.Minute)
		oldestKey := compositeRoomKey("room-0000", "auth-0000-123456")
		newerKey := compositeRoomKey("room-0001", "auth-0001-123456")
		roomsMu.Lock()
		for i := 0; i < maxRooms; i++ {
			name := fmt.Sprintf("room-%04d", i)
			auth := fmt.Sprintf("auth-%04d-123456", i)
			rooms[compositeRoomKey(name, auth)] = &Room{
				clients: make(map[*Client]struct{}),
				lastAct: base.Add(time.Duration(i) * time.Second),
				tag:     roomTag(name),
			}
		}
		roomsMu.Unlock()

		r, err := getOrCreateRoom(compositeRoomKey("replacement-room", "auth-repl-123456"), roomTag("replacement-room"))
		if err != nil || r == nil {
			t.Fatalf("expected eviction to succeed, got (%v, %v)", r, err)
		}
		if lookupRoom(oldestKey) != nil {
			t.Error("expected oldest empty room-0000 to be evicted")
		}
		if lookupRoom(newerKey) == nil {
			t.Error("expected newer empty room-0001 to remain")
		}
	})

	t.Run("returns errTooManyRooms when all rooms are active", func(t *testing.T) {
		resetGlobals(t)
		roomsMu.Lock()
		for i := 0; i < maxRooms; i++ {
			name := fmt.Sprintf("room-%04d", i)
			auth := fmt.Sprintf("auth-%04d-123456", i)
			rooms[compositeRoomKey(name, auth)] = &Room{
				clients: map[*Client]struct{}{newClient(): {}},
				lastAct: time.Now(),
				tag:     roomTag(name),
			}
		}
		roomsMu.Unlock()

		r, err := getOrCreateRoom(compositeRoomKey("overflow-room", "auth-over-123456"), roomTag("overflow-room"))
		if r != nil {
			t.Fatalf("expected nil room, got %v", r)
		}
		if !errors.Is(err, errTooManyRooms) {
			t.Fatalf("error = %v, want errTooManyRooms", err)
		}
	})
}

func TestLookupRoom(t *testing.T) {
	resetGlobals(t)

	missingKey := compositeRoomKey("nonexistent-room", "auth-none-123456")
	if got := lookupRoom(missingKey); got != nil {
		t.Fatalf("expected nil for unknown room, got %v", got)
	}
	roomsMu.Lock()
	count := len(rooms)
	roomsMu.Unlock()
	if count != 0 {
		t.Fatalf("lookupRoom must not create rooms; count = %d", count)
	}

	existingKey := compositeRoomKey("existing-room", "auth-exist-123456")
	created, err := getOrCreateRoom(existingKey, roomTag("existing-room"))
	if err != nil {
		t.Fatalf("getOrCreateRoom error = %v", err)
	}
	if got := lookupRoom(existingKey); got != created {
		t.Fatalf("lookupRoom returned %v, want %v", got, created)
	}
	if got := lookupRoom(compositeRoomKey("existing-room", "auth-wrong-123456")); got != nil {
		t.Fatalf("lookupRoom with wrong auth must return nil, got %v", got)
	}
}

func TestCleanupIdleRooms_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cleanupIdleRooms(ctx)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanupIdleRooms did not exit promptly after context cancellation")
	}
}
