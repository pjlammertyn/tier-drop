package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
	mu       sync.Mutex
	clients  map[*Client]struct{}
	lastAct  time.Time
	authHash [32]byte
	hasAuth  bool
}

// verifyOrBindAuth binds the SHA-256 digest of the first X-Room-Auth token seen
// for this room and verifies subsequent /api/send tokens in constant time.
func (r *Room) verifyOrBindAuth(token string) bool {
	sum := sha256.Sum256([]byte(token))
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasAuth {
		r.authHash = sum
		r.hasAuth = true
		return true
	}
	return subtle.ConstantTimeCompare(r.authHash[:], sum[:]) == 1
}

var (
	roomsMu sync.Mutex
	rooms   = make(map[string]*Room)
)

var errTooManyRooms = errors.New("too many rooms")

// getOrCreateRoom is used by the SSE endpoint only. When full, it evicts the
// oldest empty room before failing closed with errTooManyRooms.
func getOrCreateRoom(name string) (*Room, error) {
	roomsMu.Lock()
	defer roomsMu.Unlock()

	if r, ok := rooms[name]; ok {
		return r, nil
	}
	if len(rooms) >= maxRooms {
		var evictName string
		var oldest time.Time
		for existingName, existingRoom := range rooms {
			existingRoom.mu.Lock()
			empty := len(existingRoom.clients) == 0
			lastAct := existingRoom.lastAct
			existingRoom.mu.Unlock()
			if empty && (evictName == "" || lastAct.Before(oldest)) {
				evictName = existingName
				oldest = lastAct
			}
		}
		if evictName == "" {
			slog.Warn("room limit reached", "max_rooms", maxRooms)
			return nil, errTooManyRooms
		}
		delete(rooms, evictName)
		slog.Info("evicted idle room to make space", "room", roomTag(evictName))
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
