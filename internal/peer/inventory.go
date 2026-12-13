package peer

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
)

const pageSize = 512

type entry struct {
	Digest digest.Digest
	Size   int64
}
type page struct {
	Node, Session string
	Sequence      uint64
	More          bool
	Items         []entry
}
type pages struct {
	mu      sync.Mutex
	cache   page
	expires time.Time
}

func (n *Node) serveInventory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, err := strconv.Atoi(q.Get("offset"))
	if err != nil || offset < 0 {
		w.WriteHeader(400)
		return
	}
	p := &n.pages
	p.mu.Lock()
	if offset == 0 && time.Now().After(p.expires) {
		s := n.cluster.Snapshot()
		p.cache = page{Node: s.Node, Session: s.Session, Sequence: s.Sequence, Items: make([]entry, 0, len(s.Blobs))}
		for d, size := range s.Blobs {
			p.cache.Items = append(p.cache.Items, entry{d, size})
		}
		// Different requests may regenerate the same snapshot between pages.
		slices.SortFunc(p.cache.Items, func(a, b entry) int { return cmp.Compare(a.Digest, b.Digest) })
		p.expires = time.Now().Add(time.Second)
	}
	result := p.cache
	p.mu.Unlock()
	if offset > len(result.Items) || offset > 0 && (q.Get("session") != result.Session || q.Get("seq") != strconv.FormatUint(result.Sequence, 10)) {
		w.WriteHeader(409)
		return
	}
	end := min(len(result.Items), offset+pageSize)
	result.More = end < len(result.Items)
	result.Items = result.Items[offset:end]
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// Sync retries missed announcements and late joins without blocking gossip.
func (n *Node) Sync(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	syncOne := func(id string) {
		if n.clients[id] == nil {
			return
		}
		child, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_ = n.cluster.Index().Sync(child, id, n)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-n.cluster.Index().Changes():
			syncOne(id)
		case <-ticker.C:
			for id := range n.cluster.Members() {
				if ctx.Err() != nil {
					return
				}
				syncOne(id)
			}
		}
	}
}
