package peer

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
	s.release("fast", 5*time.Millisecond, false)
	if s.peers["fast"].latency != 2*time.Millisecond {
		t.Fatal("smoothing")
	}
}

func TestFailover(t *testing.T) {
	for _, body := range []string{"ab", "xxxx"} {
		a, b := pair(t)
		d := digest.FromString("abcd")
		if err := a.store.Put(t.Context(), d, 4, strings.NewReader("abcd")); err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		stream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Length", "4")
			w.Header().Set("Docker-Content-Digest", d.String())
			_, _ = io.WriteString(w, body)
		}))
		stream.EnableHTTP2 = true
		stream.StartTLS()
		t.Cleanup(stream.Close)
		b.clients["broken"] = stream.Client()
		b.addresses["broken"] = stream.Listener.Addr().String()
		b.selector.peers["broken"] = &stats{}
		b.selector.peers["a"].latency = time.Second
		idx := b.cluster.Index()
		for _, id := range []string{"a", "broken"} {
			idx.Join(id, "session")
			idx.Apply(discovery.Event{Version: 1, Node: id, Session: "session", Sequence: 1, Digest: d, Size: 4})
		}
		if !b.TryFetch(t.Context(), d, 4) || hits.Load() != 1 {
			t.Fatal("no failover")
		}
		if b.selector.reserve([]string{"broken"}, "") != "" {
			t.Fatal("cooldown ignored")
		}
		b.selector.peers["broken"].until = time.Now().Add(-time.Second)
		if b.selector.reserve([]string{"broken"}, "") != "broken" {
			t.Fatal("no recovery")
		}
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
