// Package discovery maintains hints about verified blobs on live nodes.
// Only the membership layer can introduce a new node or change its session.
package discovery

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/domain"
)

type Snapshot struct {
	Node     string
	Session  string
	Sequence uint64
	Blobs    map[digest.Digest]int64
}

type Event struct {
	Version  int
	Node     string
	Session  string
	Sequence uint64
	Digest   digest.Digest
	Size     int64
	Removed  bool
}

type remote struct {
	session string
	synced  time.Time
	floor   uint64
	high    uint64
	latest  map[digest.Digest]uint64
	blobs   map[digest.Digest]int64
}

type Index struct {
	mu      sync.RWMutex
	peers   map[string]*remote
	changes chan string
	events  uint64
}

func New() *Index { return &Index{peers: make(map[string]*remote), changes: make(chan string, 256)} }

func (i *Index) request(id string) {
	select {
	case i.changes <- id:
	default:
	}
}
func (i *Index) Changes() <-chan string { return i.changes }

func (i *Index) Join(id, session string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if p := i.peers[id]; p != nil && p.session == session {
		return
	}
	i.peers[id] = &remote{session: session, latest: make(map[digest.Digest]uint64), blobs: make(map[digest.Digest]int64)}
	i.request(id)
}

func (i *Index) Leave(id string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.peers, id)
}

// Apply keeps deletion tombstones until a newer inventory supersedes them.
func (i *Index) Apply(e Event) bool {
	if _, err := domain.ParseDigest(e.Digest.String()); err != nil || e.Version != 1 || e.Size < 0 {
		return false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	p := i.peers[e.Node]
	if p == nil || p.session != e.Session || e.Sequence <= p.floor || e.Sequence <= p.latest[e.Digest] {
		return false
	}
	if e.Sequence > p.high+1 {
		i.request(e.Node)
	}
	i.events++
	p.high = max(p.high, e.Sequence)
	p.latest[e.Digest] = e.Sequence
	if e.Removed {
		delete(p.blobs, e.Digest)
	} else {
		p.blobs[e.Digest] = e.Size
	}
	return true
}

func (i *Index) Events() uint64 { i.mu.RLock(); defer i.mu.RUnlock(); return i.events }

func (i *Index) Session(id string) (string, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if p := i.peers[id]; p != nil {
		return p.session, true
	}
	return "", false
}

// InventoryHealth measures age only for snapshots of the current membership sessions.
func (i *Index) InventoryHealth(now time.Time) (time.Duration, int) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	var oldest time.Duration
	missing := 0
	for _, p := range i.peers {
		if p.synced.IsZero() {
			missing++
		} else {
			oldest = max(oldest, now.Sub(p.synced))
		}
	}
	return oldest, missing
}

func (i *Index) Owners(d digest.Digest) []string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	var owners []string
	for id, p := range i.peers {
		if _, ok := p.blobs[d]; ok {
			owners = append(owners, id)
		}
	}
	return owners
}

// Miss suppresses stale hints until a newer announcement or snapshot.
func (i *Index) Miss(id, session string, d digest.Digest) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if p := i.peers[id]; p != nil && p.session == session {
		delete(p.blobs, d)
		i.request(id)
	}
}

type Source interface {
	Inventory(context.Context, string) (Snapshot, error)
}

func (i *Index) Sync(ctx context.Context, node string, src Source) error {
	snap, err := src.Inventory(ctx, node)
	if err != nil {
		return err
	}
	if snap.Node != node || snap.Blobs == nil {
		return errors.New("invalid inventory")
	}
	for d, n := range snap.Blobs {
		if _, err := domain.ParseDigest(d.String()); err != nil || n < 0 {
			return errors.New("invalid descriptor")
		}
	}
	blobs := maps.Clone(snap.Blobs)
	i.mu.Lock()
	defer i.mu.Unlock()
	p := i.peers[node]
	if p == nil || p.session != snap.Session || p.floor > snap.Sequence {
		return errors.New("stale inventory")
	}
	// Replay changes delivered while the snapshot was in transit.
	for d, seq := range p.latest {
		if seq <= snap.Sequence {
			delete(p.latest, d)
			continue
		}
		if n, ok := p.blobs[d]; ok {
			blobs[d] = n
		} else {
			delete(blobs, d)
		}
	}
	p.blobs = blobs
	p.synced = time.Now()
	p.floor = snap.Sequence
	p.high = max(p.high, snap.Sequence)
	return nil
}
