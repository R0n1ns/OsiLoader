package peer

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/storage/cas"
)

type stats struct {
	active  int
	until   time.Time
	latency time.Duration
}

type selector struct {
	mu    sync.Mutex
	peers map[string]*stats
}

func (s *selector) reserve(candidates []string, skip string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *stats
	var name string
	rand.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })
	for _, id := range candidates {
		p := s.peers[id]
		if p == nil || id == skip || p.active >= 3 || time.Now().Before(p.until) {
			continue
		}
		if best == nil || p.active < best.active || p.active == best.active && p.latency < best.latency {
			best, name = p, id
		}
	}
	if best != nil {
		best.active++
	}
	return name
}

func (s *selector) release(id string, elapsed time.Duration, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[id]
	p.active--
	if failed {
		p.until = time.Now().Add(30 * time.Second)
	}
	if elapsed <= 0 {
		return
	}
	if p.latency == 0 {
		p.latency = elapsed
	} else {
		p.latency = (3*p.latency + elapsed) / 4
	}
}

// TryFetch tries at most two distinct owners. Only a verified CAS publication
// is a hit. Authorization and registry fallback belong to the caller.
func (n *Node) TryFetch(ctx context.Context, d digest.Digest, size int64) bool {
	var last string
	for range 2 {
		if ctx.Err() != nil {
			return false
		}
		id := n.selector.reserve(n.cluster.Index().Owners(d), last)
		if id == "" {
			return false
		}
		last = id
		start := time.Now()
		var first atomic.Int64
		trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { first.Store(time.Since(start).Nanoseconds()) }}
		err := n.Fetch(httptrace.WithClientTrace(ctx, trace), id, d, size)
		if err == nil {
			n.selector.release(id, time.Duration(first.Load()), false)
			return true
		}
		if errors.Is(err, cas.ErrQuota) {
			n.selector.release(id, 0, false)
			return false
		}
		n.selector.release(id, 0, ctx.Err() == nil && !errors.Is(err, ErrMissing))
		if errors.Is(err, ErrMissing) {
			n.cluster.Index().Miss(id, d)
		}
	}
	return false
}
