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

const (
	maxPeerTransfers = 3
	minRateBlob      = 64 << 10
	minRateSamples   = 2
	sampleLifetime   = 2 * time.Minute
	cooldown         = 30 * time.Second
)

type stats struct {
	session        string
	active         int
	until, updated time.Time
	latency        time.Duration
	rate           float64
	samples        int
}

type selector struct {
	mu       sync.Mutex
	peers    map[string]*stats
	capacity chan struct{}
}

type reservation struct {
	id, session string
	wait        <-chan struct{}
}

func (p *stats) clearEstimate() {
	p.latency, p.rate, p.samples, p.updated = 0, 0, 0, time.Time{}
}

func (s *selector) reserve(candidates []string, skip string, size int64, sessionOf func(string) (string, bool)) reservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *stats
	var chosen reservation
	saturated := false
	now := time.Now()
	rand.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })
	for _, id := range candidates {
		p := s.peers[id]
		if p == nil || id == skip {
			continue
		}
		session, live := sessionOf(id)
		if !live {
			continue
		}
		if session != p.session {
			*p = stats{session: session, active: p.active}
		}
		if now.Before(p.until) {
			continue
		}
		if p.active >= maxPeerTransfers {
			saturated = true
			continue
		}
		if !p.updated.IsZero() && now.Sub(p.updated) >= sampleLifetime {
			p.clearEstimate()
		}
		if best == nil || p.active < best.active || p.active == best.active && p.prefer(best, size) {
			best, chosen = p, reservation{id: id, session: session}
		}
	}
	if best != nil {
		best.active++
	} else if saturated {
		if s.capacity == nil {
			s.capacity = make(chan struct{})
		}
		chosen.wait = s.capacity
	}
	return chosen
}

func (p *stats) prefer(other *stats, size int64) bool {
	if size < minRateBlob {
		return p.latency < other.latency
	}
	if p.samples < minRateSamples || other.samples < minRateSamples {
		// Give idle, unsampled owners a chance to prove their throughput.
		if p.samples != other.samples {
			return p.samples < other.samples
		}
		return p.latency < other.latency
	}
	return p.latency.Seconds()+float64(size)/p.rate < other.latency.Seconds()+float64(size)/other.rate
}

func (s *selector) release(selected reservation, latency, read time.Duration, size int64, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[selected.id]
	p.active--
	if s.capacity != nil {
		close(s.capacity)
		s.capacity = nil
	}
	if p.session != selected.session {
		return
	}
	now := time.Now()
	if failed {
		p.until = now.Add(cooldown)
		p.clearEstimate()
		return
	}
	if latency > 0 {
		if p.latency == 0 {
			p.latency = latency
		} else {
			p.latency += (latency - p.latency) / 4
		}
	}
	if size >= minRateBlob && read > 0 {
		if !p.updated.IsZero() && now.Sub(p.updated) >= sampleLifetime {
			p.rate, p.samples = 0, 0
		}
		rate := float64(size) / read.Seconds()
		if p.samples == 0 {
			p.rate = rate
		} else {
			p.rate += (rate - p.rate) / 4
		}
		p.samples = min(p.samples+1, minRateSamples)
		p.updated = now
	}
}

// waitForOwner holds no peer slot while waiting. The caller has already
// been admitted to the global download manager for this digest.
func (n *Node) waitForOwner(ctx context.Context, d digest.Digest, size int64, skip string) reservation {
	index := n.cluster.Index()
	for ctx.Err() == nil {
		selected := n.selector.reserve(index.Owners(d), skip, size, index.Session)
		if selected.wait == nil {
			return selected
		}
		select {
		case <-ctx.Done():
			return reservation{}
		case <-selected.wait:
		}
	}
	return reservation{}
}

// TryFetch tries at most two distinct owners. Only a verified CAS publication
// is a hit. Authorization and registry fallback belong to the caller.
func (n *Node) TryFetch(ctx context.Context, d digest.Digest, size int64) bool {
	idx := n.cluster.Index()
	var last string
	for range 2 {
		selected := n.waitForOwner(ctx, d, size, last)
		if selected.id == "" {
			return false
		}
		last = selected.id
		start := time.Now()
		var first atomic.Int64
		var read time.Duration
		trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { first.Store(time.Since(start).Nanoseconds()) }}
		err := n.fetchObserved(httptrace.WithClientTrace(ctx, trace), last, d, size, &read)
		if err == nil {
			n.selector.release(selected, time.Duration(first.Load()), read, size, false)
			return true
		}
		quota := errors.Is(err, cas.ErrQuota)
		missing := errors.Is(err, ErrMissing)
		n.selector.release(selected, 0, 0, 0, !quota && !missing && ctx.Err() == nil)
		if quota {
			return false
		}
		if missing {
			idx.Miss(last, selected.session, d)
		}
	}
	return false
}
