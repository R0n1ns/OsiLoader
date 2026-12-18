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
	session := func(string) (string, bool) { return "", true }
	if s.reserve(choices, "", 4, session).id != "fast" || s.reserve(choices, "", 4, session).id != "slow" {
		t.Fatal("unexpected preference")
	}
	if s.reserve(choices, "fast", 4, session).id != "slow" {
		t.Fatal("same source twice")
	}
	s.release(reservation{id: "fast"}, 5*time.Millisecond, 0, 0, false)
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
		b.selector.peers["a"].session = "session"
		idx := b.cluster.Index()
		for _, id := range []string{"a", "broken"} {
			idx.Join(id, "session")
			idx.Apply(discovery.Event{Version: 1, Node: id, Session: "session", Sequence: 1, Digest: d, Size: 4})
		}
		if !b.TryFetch(t.Context(), d, 4) || hits.Load() != 1 {
			t.Fatal("no failover")
		}
		if b.selector.reserve([]string{"broken"}, "", 4, idx.Session).id != "" {
			t.Fatal("cooldown ignored")
		}
		b.selector.peers["broken"].until = time.Now().Add(-time.Second)
		if b.selector.reserve([]string{"broken"}, "", 4, idx.Session).id != "broken" {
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

func TestSelectorExpiresMeasurementsAndResetsSession(t *testing.T) {
	s := selector{peers: map[string]*stats{"peer": {
		session: "old", active: 1, rate: 4096, samples: 2,
		updated: time.Now(), until: time.Now().Add(cooldown),
	}}}
	current := func(string) (string, bool) { return "new", true }
	lease := s.reserve([]string{"peer"}, "", minRateBlob, current)
	p := s.peers["peer"]
	if lease.session != "new" || p.samples != 0 || p.rate != 0 || p.active != 2 {
		t.Fatalf("old session state carried forward: %+v", p)
	}
	s.release(reservation{id: "peer", session: "old"}, time.Millisecond, time.Millisecond, minRateBlob, true)
	if p.active != 1 || !p.until.IsZero() {
		t.Fatalf("old transfer penalized new session: %+v", p)
	}
	s.release(lease, time.Millisecond, 5*time.Millisecond, minRateBlob, false)
	if p.rate <= 0 || p.samples != 1 {
		t.Fatalf("verified response did not train selector: %+v", p)
	}
	p.updated = time.Now().Add(-sampleLifetime - time.Second)
	lease = s.reserve([]string{"peer"}, "", minRateBlob, current)
	if p.samples != 0 || p.rate != 0 || p.latency != 0 || lease.id == "" {
		t.Fatalf("expired estimate retained: %+v", p)
	}
	s.release(lease, 0, 0, 0, true)
	if s.reserve([]string{"peer"}, "", minRateBlob, current).id != "" {
		t.Fatal("failed owner bypassed cooldown")
	}
	p.until = time.Now().Add(-time.Second)
	lease = s.reserve([]string{"peer"}, "", minRateBlob, current)
	if lease.id == "" {
		t.Fatal("owner failed to return after cooldown")
	}
	s.release(lease, 0, 0, 0, false)
}
