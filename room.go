package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

var roomNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`)

// ---------------------------------------------------------------------------
// Rooms and clients
// ---------------------------------------------------------------------------

type Client struct {
	ch          chan []byte   // never closed; readers exit via done / request context
	done        chan struct{} // closed when the client is evicted
	once        sync.Once
	queuedBytes atomic.Int64
}

func newClient() *Client {
	return &Client{ch: make(chan []byte, clientBufSize), done: make(chan struct{})}
}

func (c *Client) kick() { c.once.Do(func() { close(c.done) }) }

// enqueue buffers a read-only frame while enforcing both message-count and byte caps.
func (c *Client) enqueue(frame []byte) bool {
	size := int64(len(frame))
	if c.queuedBytes.Add(size) > maxClientQueuedBytes {
		c.queuedBytes.Add(-size)
		c.kick()
		return false
	}
	select {
	case c.ch <- frame:
		return true
	default:
		c.queuedBytes.Add(-size)
		c.kick()
		return false
	}
}

func (c *Client) dequeue(frame []byte) {
	c.queuedBytes.Add(-int64(len(frame)))
}

type Room struct {
	mu      sync.Mutex
	clients map[*Client]struct{}
	lastAct time.Time
	tag     string
}

// compositeRoomKey binds the room ID and X-Room-Auth token into the server map key
// using a null-byte separator so stolen room IDs cannot subscribe to or TOFU-lock
// another user's room.
func compositeRoomKey(roomName, roomAuth string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(roomName))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(roomAuth))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

var (
	roomsMu sync.Mutex
	rooms   = make(map[[32]byte]*Room)
)

var errTooManyRooms = errors.New("too many rooms")

// getOrCreateRoom is used by the authenticated SSE endpoint only. When full, it
// evicts the oldest empty room before failing closed with errTooManyRooms.
func getOrCreateRoom(key [32]byte, tag string) (*Room, error) {
	roomsMu.Lock()
	defer roomsMu.Unlock()

	if r, ok := rooms[key]; ok {
		return r, nil
	}
	if len(rooms) >= maxRooms {
		var evictKey [32]byte
		var evictTag string
		var hasEvict bool
		var oldest time.Time
		for existingKey, existingRoom := range rooms {
			existingRoom.mu.Lock()
			empty := len(existingRoom.clients) == 0
			lastAct := existingRoom.lastAct
			existingTag := existingRoom.tag
			existingRoom.mu.Unlock()
			if empty && (!hasEvict || lastAct.Before(oldest)) {
				evictKey = existingKey
				evictTag = existingTag
				hasEvict = true
				oldest = lastAct
			}
		}
		if !hasEvict {
			slog.Warn("room limit reached", "max_rooms", maxRooms)
			return nil, errTooManyRooms
		}
		delete(rooms, evictKey)
		slog.Info("evicted idle room to make space", "room", evictTag)
	}
	r := &Room{clients: make(map[*Client]struct{}), lastAct: time.Now(), tag: tag}
	rooms[key] = r
	slog.Info("room created", "room", tag, "active_rooms", len(rooms))
	return r, nil
}

// lookupRoom never creates rooms; /api/send uses it so that POSTing can't be
// used to exhaust the room table.
func lookupRoom(key [32]byte) *Room {
	roomsMu.Lock()
	defer roomsMu.Unlock()
	return rooms[key]
}

func cleanupIdleRooms(ctx context.Context) {
	t := time.NewTicker(1 * time.Minute)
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
