package peer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/discovery"
)

func TestSelector(t *testing.T) {
	s := selector{peers: map[string]*stats{"busy": {active: 3}, "slow": {latency: 10 * time.Millisecond}, "fast": {latency: time.Millisecond}}}
	choices := []string{"busy", "slow", "fast", "unknown"}
	if s.reserve(choices, "") != "fast" || s.reserve(choices, "") != "slow" {
		t.Fatal("unexpected preference")
	}
	if s.reserve(choices, "fast") != "slow" {
		t.Fatal("same source twice")
	}
	s.release("fast", 5*time.Millisecond)
	if s.peers["fast"].latency != 2*time.Millisecond {
		t.Fatal("smoothing")
	}
}

func TestPeerFirst(t *testing.T) {
	a, b := pair(t)
	ctx := t.Context()
	d := digest.FromString("test")
	idx := b.cluster.Index()
	idx.Join("a", "session")
	event := discovery.Event{Version: 1, Node: "a", Session: "session", Sequence: 1, Digest: d, Size: 4}
	idx.Apply(event)
	if b.TryFetch(ctx, d, 4) || len(idx.Owners(d)) != 0 {
		t.Fatal("stale hint")
	}
	if err := a.store.Put(ctx, d, 4, strings.NewReader("test")); err != nil {
		t.Fatal(err)
	}
	event.Sequence++
	idx.Apply(event)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if b.TryFetch(canceled, d, 4) {
		t.Fatal("canceled")
	}
	if !b.TryFetch(ctx, d, 4) {
		t.Fatal("missing peer transfer")
	}
}
