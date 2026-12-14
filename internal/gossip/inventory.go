package gossip

import (
	"crypto/rand"
	"encoding/json"
	"maps"
	"sync"

	"github.com/hashicorp/memberlist"
	"github.com/opencontainers/go-digest"
	"osiServ/internal/discovery"
	"osiServ/internal/storage/cas"
)

type inventory struct {
	mu    sync.RWMutex
	local discovery.Snapshot
	index *discovery.Index
	queue memberlist.TransmitLimitedQueue
}

func newInventory(id string) *inventory {
	return &inventory{local: discovery.Snapshot{Node: id, Session: rand.Text(), Blobs: make(map[digest.Digest]int64)}, index: discovery.New(), queue: memberlist.TransmitLimitedQueue{RetransmitMult: 4}}
}
func (v *inventory) NodeMeta(limit int) []byte {
	if len(v.local.Session) > limit {
		return nil
	}
	return []byte(v.local.Session)
}
func (v *inventory) LocalState(bool) []byte        { return nil }
func (v *inventory) MergeRemoteState([]byte, bool) {}
func (v *inventory) GetBroadcasts(overhead, limit int) [][]byte {
	return v.queue.GetBroadcasts(overhead, limit)
}
func (v *inventory) NotifyMsg(data []byte) {
	var e discovery.Event
	if len(data) <= 1024 && json.Unmarshal(data, &e) == nil && v.index.Apply(e) {
		v.enqueue(append([]byte(nil), data...))
	}
}

type message []byte

func (message) UniqueBroadcast()                      {}
func (message) Invalidates(memberlist.Broadcast) bool { return false }
func (m message) Message() []byte                     { return m }
func (message) Finished()                             {}

func (c *Cluster) Snapshot() discovery.Snapshot {
	v := c.live.inventory
	v.mu.RLock()
	defer v.mu.RUnlock()
	s := v.local
	s.Blobs = maps.Clone(s.Blobs)
	return s
}
func (c *Cluster) Index() *discovery.Index { return c.live.inventory.index }

// Advertise wraps durable index operations so failed writes are never announced.
func (c *Cluster) Advertise(db cas.Index) cas.Index { return &published{db, c.live.inventory} }

type published struct {
	db  cas.Index
	inv *inventory
}

func (p *published) Reconcile(blobs map[digest.Digest]int64) error {
	if err := p.db.Reconcile(blobs); err != nil {
		return err
	}
	p.inv.mu.Lock()
	defer p.inv.mu.Unlock()
	p.inv.local.Blobs = maps.Clone(blobs)
	p.inv.local.Sequence++
	return nil
}
func (p *published) Record(d digest.Digest, n int64) error {
	if err := p.db.Record(d, n); err != nil {
		return err
	}
	p.inv.change(d, n, false)
	return nil
}
func (p *published) Oldest() ([]digest.Digest, error) { return p.db.Oldest() }
func (p *published) Forget(d digest.Digest) error {
	if err := p.db.Forget(d); err != nil {
		return err
	}
	p.inv.change(d, 0, true)
	return nil
}
func (v *inventory) change(d digest.Digest, n int64, removed bool) {
	v.mu.Lock()
	old, exists := v.local.Blobs[d]
	if removed {
		delete(v.local.Blobs, d)
	} else if exists && old == n {
		v.mu.Unlock()
		return
	} else {
		v.local.Blobs[d] = n
	}
	v.local.Sequence++
	e := discovery.Event{Version: 1, Node: v.local.Node, Session: v.local.Session, Sequence: v.local.Sequence, Digest: d, Size: n, Removed: removed}
	v.mu.Unlock()
	data, _ := json.Marshal(e)
	v.enqueue(data)
}

func (v *inventory) enqueue(data []byte) {
	v.queue.QueueBroadcast(message(data))
	// Inventory reconciliation repairs dropped events after long partitions.
	v.queue.Prune(4096)
}
