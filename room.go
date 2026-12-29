package main

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"sync"
	"time"
)

var roomNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`)

// ---------------------------------------------------------------------------
// Rooms and clients
// ---------------------------------------------------------------------------

type Client struct {
	ch   chan []byte   // never closed; readers exit via done / request context
	done chan struct{} // closed when the client is evicted
	once sync.Once
}

func newClient() *Client {
	return &Client{ch: make(chan []byte, clientBufSize), done: make(chan struct{})}
}

func (c *Client) kick() { c.once.Do(func() { close(c.done) }) }

type Room struct {
	mu      sync.Mutex
	clients map[*Client]struct{}
	lastAct time.Time
}

var (
	roomsMu sync.Mutex
	rooms   = make(map[string]*Room)
)

var errTooManyRooms = errors.New("too many rooms")

// getOrCreateRoom is used by the SSE endpoint only.
func getOrCreateRoom(name string) (*Room, error) {
	roomsMu.Lock()
	defer roomsMu.Unlock()

	if r, ok := rooms[name]; ok {
		return r, nil
	}
	if len(rooms) >= maxRooms {
		slog.Warn("room limit reached", "max_rooms", maxRooms)
		return nil, errTooManyRooms
	}
	r := &Room{clients: make(map[*Client]struct{}), lastAct: time.Now()}
	rooms[name] = r
	slog.Info("room created", "room", roomTag(name), "active_rooms", len(rooms))
	return r, nil
}

// lookupRoom never creates rooms; /api/send uses it so that POSTing can't be
// used to exhaust the room table.
func lookupRoom(name string) *Room {
	roomsMu.Lock()
	defer roomsMu.Unlock()
	return rooms[name]
}

func cleanupIdleRooms(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Debug("idle room cleanup stopped")
			return
		case <-t.C:
		}
		now := time.Now()
		removed := 0
		roomsMu.Lock() // lock order: roomsMu -> room.mu
		for name, room := range rooms {
			room.mu.Lock()
			if len(room.clients) == 0 && now.Sub(room.lastAct) > roomIdleTimeout {
				delete(rooms, name)
				removed++
			}
			room.mu.Unlock()
		}
		remaining := len(rooms)
		roomsMu.Unlock()
		if removed > 0 {
			slog.Info("pruned idle rooms", "removed", removed, "active_rooms", remaining)
		}
	}
}
