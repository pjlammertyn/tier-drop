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

func TestGetOrCreateRoom(t *testing.T) {
	t.Run("creates and reuses room", func(t *testing.T) {
		resetGlobals(t)
		r1, err := getOrCreateRoom("roomOne1")
		if err != nil {
			t.Fatalf("getOrCreateRoom first call error = %v", err)
		}
		if r1 == nil {
			t.Fatal("expected non-nil room")
		}
		r2, err := getOrCreateRoom("roomOne1")
		if err != nil {
			t.Fatalf("getOrCreateRoom second call error = %v", err)
		}
		if r1 != r2 {
			t.Fatal("expected same *Room pointer on repeat call")
		}
	})

	t.Run("returns errTooManyRooms at maxRooms", func(t *testing.T) {
		resetGlobals(t)
		roomsMu.Lock()
		for i := 0; i < maxRooms; i++ {
			rooms[fmt.Sprintf("room-%04d", i)] = &Room{clients: make(map[*Client]struct{}), lastAct: time.Now()}
		}
		roomsMu.Unlock()

		r, err := getOrCreateRoom("overflow-room")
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

	if got := lookupRoom("nonexistent-room"); got != nil {
		t.Fatalf("expected nil for unknown room, got %v", got)
	}
	roomsMu.Lock()
	count := len(rooms)
	roomsMu.Unlock()
	if count != 0 {
		t.Fatalf("lookupRoom must not create rooms; count = %d", count)
	}

	created, err := getOrCreateRoom("existing-room")
	if err != nil {
		t.Fatalf("getOrCreateRoom error = %v", err)
	}
	if got := lookupRoom("existing-room"); got != created {
		t.Fatalf("lookupRoom returned %v, want %v", got, created)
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
