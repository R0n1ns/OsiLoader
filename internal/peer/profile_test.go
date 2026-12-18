package peer

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/discovery"
	"osiServ/internal/metrics"
)

func TestSourceProfile(t *testing.T) {
	_, node := pair(t)
	var profileBodies sync.Map
	idx := node.cluster.Index()
	ids := []string{"fast", "slow-1", "slow-2", "slow-3"}
	delays := []time.Duration{20 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond}
	blob := append(make([]byte, 128<<10), make([]byte, 8)...)
	var hits [4]atomic.Int64
	for i, id := range ids {
		idx.Join(id, "profile")
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits[i].Add(1)
			d := digest.Digest(r.URL.Path[len("/internal/v1/blobs/"):])
			// Reconstruct the fixture using the digest stored before the request.
			body, _ := profileBodies.Load(d)
			raw := body.([]byte)
			time.Sleep(5 * time.Millisecond)
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			w.Header().Set("Docker-Content-Digest", d.String())
			w.WriteHeader(http.StatusOK)
			if err := http.NewResponseController(w).Flush(); err != nil {
				return
			}
			time.Sleep(delays[i])
			_, _ = w.Write(raw)
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		node.clients[id] = server.Client()
		node.addresses[id] = server.Listener.Addr().String()
		node.selector.peers[id] = &stats{}
	}
	pull := func(sources []string) time.Duration {
		if _, err := rand.Read(blob[len(blob)-8:]); err != nil {
			t.Fatal(err)
		}
		raw := bytes.Clone(blob)
		d := digest.FromBytes(raw)
		profileBodies.Store(d, raw)
		defer profileBodies.Delete(d)
		for _, id := range sources {
			if !idx.Apply(discovery.Event{Version: 1, Node: id, Session: "profile", Sequence: uint64(slices.Index(ids, id)+1) + uint64(len(raw)), Digest: d, Size: int64(len(raw))}) {
				t.Fatal("hint rejected")
			}
		}
		start := time.Now()
		if !node.TryFetch(t.Context(), d, int64(len(raw))) {
			t.Fatal("fetch failed")
		}
		elapsed := time.Since(start)
		if err := node.store.Delete(d); err != nil {
			t.Fatal(err)
		}
		return elapsed
	}
	for _, id := range ids {
		for range 3 {
			pull([]string{id})
		}
	}
	for i := range hits {
		hits[i].Store(0)
	}
	durations := make([]time.Duration, 0, 10)
	for range 10 {
		durations = append(durations, pull(ids))
	}
	slices.Sort(durations)
	t.Logf("fast=%d/10 p95_ms=%.2f", hits[0].Load(), float64(durations[9])/float64(time.Millisecond))
	if hits[0].Load() < 8 {
		t.Fatal("fast owner chosen fewer than 8 times")
	}
}

func TestInventoryProfile(t *testing.T) {
	inventoryProfile(t, []string{"a"})
}

func TestInventoryHealthyNeighbors(t *testing.T) {
	inventoryProfile(t, []string{"a", "b", "c"})
}

func inventoryProfile(t *testing.T, ids []string) {
	t.Helper()
	_, node := pair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	hang := make(chan struct{})
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(503)
	}))
	slow.EnableHTTP2 = true
	slow.StartTLS()
	t.Cleanup(slow.Close)
	defer close(hang)
	node.clients["slow"] = slow.Client()
	node.addresses["slow"] = slow.Listener.Addr().String()
	idx := node.cluster.Index()
	idx.Join("slow", "profile")
	for _, id := range ids {
		upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, `{"Node":%q,"Session":"profile","Sequence":5,"Items":[{"Digest":"%s","Size":4}]}`, id, digest.FromString("snapshot"))
		}))
		upstream.EnableHTTP2 = true
		upstream.StartTLS()
		t.Cleanup(upstream.Close)
		node.clients[id] = upstream.Client()
		node.addresses[id] = upstream.Listener.Addr().String()
		idx.Join(id, "profile")
	}

	done := make(chan struct{})
	const period = 125 * time.Millisecond
	start := time.Now()
	go func() { defer close(done); node.Sync(ctx, period) }()
	var elapsed time.Duration
	for time.Since(start) < 2*period {
		if len(idx.Owners(digest.FromString("snapshot"))) == len(ids) {
			elapsed = time.Since(start)
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	t.Logf("healthy_ms=%.2f within_two_periods=%t", float64(elapsed)/float64(time.Millisecond), elapsed > 0)
	if elapsed == 0 {
		t.Fatal("healthy neighbor delayed by blocked peer")
	}
}

func TestInventoryConflictRetriesWithoutPublishingPartialSnapshot(t *testing.T) {
	_, node := pair(t)
	idx := node.cluster.Index()
	idx.Join("a", "session")
	old, newBlob := digest.FromString("old"), digest.FromString("new")
	var calls atomic.Int32
	var reject atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			w.WriteHeader(http.StatusConflict)
			return
		}
		switch calls.Add(1) {
		case 1:
			_, _ = fmt.Fprintf(w, `{"Node":"a","Session":"session","Sequence":1,"More":true,"Items":[{"Digest":"%s","Size":3}]}`, old)
		case 2:
			if r.URL.Query().Get("offset") != "1" {
				t.Error("wrong continuation")
			}
			w.WriteHeader(http.StatusConflict)
		default:
			if r.URL.Query().Get("offset") != "0" {
				t.Error("retry must begin a new snapshot")
			}
			_, _ = fmt.Fprintf(w, `{"Node":"a","Session":"session","Sequence":2,"Items":[{"Digest":"%s","Size":3}]}`, newBlob)
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	node.clients["a"] = server.Client()
	node.addresses["a"] = server.Listener.Addr().String()
	node.Metrics = metrics.New()
	node.RegisterInventoryMetrics()
	node.syncInventory(t.Context(), "a")
	if calls.Load() != 3 || len(idx.Owners(old)) != 0 || len(idx.Owners(newBlob)) != 1 {
		t.Fatal("partial inventory published or recovered snapshot missing")
	}
	w := httptest.NewRecorder()
	node.Metrics.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{"osiserv_inventory_conflicts_total 1", "osiserv_inventory_sync_errors_total 0", "osiserv_inventory_oldest_age_seconds ", "osiserv_inventory_missing_snapshots 0"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Error("missing metric", want)
		}
	}
	reject.Store(true)
	node.syncInventory(t.Context(), "a")
	if node.syncConflicts.Load() != 3 || node.syncErrors.Load() != 1 || len(idx.Owners(newBlob)) != 1 {
		t.Fatal("failed retry changed the last accepted snapshot or metrics")
	}
	idx.Join("a", "replacement")
	idx.Apply(discovery.Event{Version: 1, Node: "a", Session: "replacement", Sequence: 1, Digest: newBlob, Size: 3})
	idx.Miss("a", "session", newBlob)
	if len(idx.Owners(newBlob)) != 1 {
		t.Fatal("old-session miss removed a new hint")
	}
	if age, missing := idx.InventoryHealth(time.Now()); age != 0 || missing != 1 {
		t.Fatal(age, missing)
	}
}

func TestInventoryWorkersBoundQueueAndCoalesce(t *testing.T) {
	_, node := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan string, 16)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	idx := node.cluster.Index()
	ids := []string{"a", "b", "c", "d", "e"}
	for _, id := range ids {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case started <- id:
			case <-r.Context().Done():
				return
			}
			select {
			case <-release:
				_, _ = fmt.Fprintf(w, `{"Node":%q,"Session":"bound","Sequence":1000,"Items":[]}`, id)
			case <-r.Context().Done():
			}
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		node.clients[id] = server.Client()
		node.addresses[id] = server.Listener.Addr().String()
		idx.Join(id, "bound")
	}
	done := make(chan struct{})
	go func() { defer close(done); node.Sync(ctx, time.Hour) }()
	defer func() { cancel(); <-done }()
	first := map[string]bool{}
	for range inventoryWorkers {
		select {
		case id := <-started:
			first[id] = true
		case <-ctx.Done():
			t.Fatal("workers did not start")
		}
	}
	if len(first) != inventoryWorkers {
		t.Fatal("duplicate worker:", first)
	}
	for i := range 16 {
		idx.Apply(discovery.Event{Version: 1, Node: "a", Session: "bound", Sequence: 2 * uint64(i+1), Digest: digest.FromString(fmt.Sprint(i))})
	}
	for len(idx.Changes()) != 0 {
		if ctx.Err() != nil {
			t.Fatal("queue stopped accepting events with busy workers")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case id := <-started:
		t.Fatal("worker limit exceeded", id)
	case <-time.After(20 * time.Millisecond):
	}
	// Release the workers. The two queued nodes and a single coalesced
	// follow-up for "a" must run, with no duplicate calls for other nodes.
	releaseOnce.Do(func() { close(release) })
	next := map[string]int{}
	for range 3 {
		select {
		case id := <-started:
			next[id]++
		case <-ctx.Done():
			t.Fatal("queued work did not finish")
		}
	}
	if !first["a"] || next["a"] != 1 || next["d"] != 1 || next["e"] != 1 {
		t.Fatal(first, next)
	}
	select {
	case id := <-started:
		t.Fatal("duplicate queued sync", id)
	case <-time.After(20 * time.Millisecond):
	}
}
