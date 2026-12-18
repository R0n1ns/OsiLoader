package peer

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
)

const pageSize = 512
const inventoryWorkers = 3

var errInventoryConflict = errors.New("inventory snapshot changed")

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

// RegisterInventoryMetrics exposes bounded aggregates for active membership sessions.
func (n *Node) RegisterInventoryMetrics() {
	index := n.cluster.Index()
	n.Metrics.Counter("inventory_conflicts_total", "Inventory page conflicts.", func() float64 { return float64(n.syncConflicts.Load()) })
	n.Metrics.Counter("inventory_sync_errors_total", "Inventory reconciliations that failed.", func() float64 { return float64(n.syncErrors.Load()) })
	n.Metrics.Gauge("inventory_oldest_age_seconds", "Age of the oldest accepted snapshot in the active membership.", func() float64 {
		age, _ := index.InventoryHealth(time.Now())
		return age.Seconds()
	})
	n.Metrics.Gauge("inventory_missing_snapshots", "Active peers without a snapshot in their current session.", func() float64 {
		_, missing := index.InventoryHealth(time.Now())
		return float64(missing)
	})
}

func (n *Node) syncInventory(ctx context.Context, id string) {
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	index := n.cluster.Index()
	for attempt := range 2 {
		err := index.Sync(child, id, n)
		if errors.Is(err, errInventoryConflict) {
			n.syncConflicts.Add(1)
			if attempt == 0 && child.Err() == nil {
				continue
			}
		}
		if err != nil && ctx.Err() == nil {
			n.syncErrors.Add(1)
		}
		return
	}
}

// Sync bounds work across peers. A join or gap during an active sync queues
// one follow-up, while periodic ticks skip active work.
func (n *Node) Sync(ctx context.Context, interval time.Duration) {
	index := n.cluster.Index()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	finished := make(chan string, inventoryWorkers)
	running := make(map[string]bool)
	queued := make(map[string]bool)
	var pending []string
	enqueue := func(id string, event bool) {
		if n.clients[id] == nil {
			return
		}
		if _, active := running[id]; active {
			if event {
				running[id] = true
			}
			return
		}
		if !queued[id] {
			pending = append(pending, id)
			queued[id] = true
		}
	}
	for ctx.Err() == nil {
		for len(running) < inventoryWorkers && len(pending) > 0 {
			id := pending[0]
			pending = pending[1:]
			delete(queued, id)
			if _, live := index.Session(id); !live {
				continue
			}
			running[id] = false
			workers.Go(func() { n.syncInventory(ctx, id); finished <- id })
		}
		select {
		case <-ctx.Done():
			return
		case id := <-finished:
			dirty := running[id]
			delete(running, id)
			if dirty {
				enqueue(id, false)
			}
		case id := <-index.Changes():
			enqueue(id, true)
		case <-ticker.C:
			for id := range n.cluster.Members() {
				enqueue(id, false)
			}
		}
	}
}
