package peer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/discovery"
	"osiServ/internal/download"
	"osiServ/internal/storage/cas"
	"osiServ/internal/storage/metadata"
)

type layerFixture struct {
	node    *Node
	keys    []digest.Digest
	bodies  map[digest.Digest][]byte
	servers map[string]*httptest.Server
}

func newLayerFixture(t testing.TB, count, owners int, serve func(http.ResponseWriter, *http.Request, string, digest.Digest, []byte)) layerFixture {
	t.Helper()
	_, node := pair(t)
	index := node.cluster.Index()
	f := layerFixture{node: node, bodies: make(map[digest.Digest][]byte), servers: make(map[string]*httptest.Server)}
	for i := range count {
		raw := bytes.Repeat([]byte{byte(i)}, (1<<20)/count)
		d := digest.FromBytes(raw)
		f.keys = append(f.keys, d)
		f.bodies[d] = raw
	}
	for i := range owners {
		id := fmt.Sprintf("owner-%d", i)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d := digest.Digest(strings.TrimPrefix(r.URL.Path, "/internal/v1/blobs/"))
			serve(w, r, id, d, f.bodies[d])
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		f.servers[id] = server
		node.clients[id] = server.Client()
		node.addresses[id] = server.Listener.Addr().String()
		node.selector.peers[id] = &stats{}
		index.Join(id, "batch")
		for j, d := range f.keys {
			index.Apply(discovery.Event{Version: 1, Node: id, Session: "batch", Sequence: uint64(j + 1), Digest: d, Size: int64(len(f.bodies[d]))})
		}
	}
	return f
}

func sendFixtureBlob(w http.ResponseWriter, d digest.Digest, raw []byte) {
	w.Header().Set("Docker-Content-Digest", d.String())
	w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
	_, _ = w.Write(raw)
}

func (f layerFixture) pull(ctx context.Context, m *download.Manager, d digest.Digest, fallback func(context.Context) error) error {
	return m.Do(ctx, d, func(ctx context.Context) error {
		if f.node.TryFetch(ctx, d, int64(len(f.bodies[d]))) {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return fallback(ctx)
	})
}

func BenchmarkIndependentLayers(b *testing.B) {
	for _, count := range []int{1, 4} {
		for _, owners := range []int{1, 2} {
			b.Run(fmt.Sprintf("%d-layers-%d-owners", count, owners), func(b *testing.B) {
				f := newLayerFixture(b, count, owners, func(w http.ResponseWriter, r *http.Request, _ string, d digest.Digest, raw []byte) {
					timer := time.NewTimer(time.Duration(len(raw)) * 160 * time.Millisecond / (1 << 20))
					defer timer.Stop()
					select {
					case <-r.Context().Done():
						return
					case <-timer.C:
					}
					sendFixtureBlob(w, d, raw)
				})
				m := download.New(4)
				defer m.Close()
				var upstream atomic.Int64
				b.ReportAllocs()
				b.SetBytes(1 << 20)
				for b.Loop() {
					start := make(chan struct{})
					var pulls sync.WaitGroup
					for _, d := range f.keys {
						pulls.Go(func() {
							<-start
							err := f.pull(b.Context(), m, d, func(ctx context.Context) error {
								raw := f.bodies[d]
								upstream.Add(int64(len(raw)))
								timer := time.NewTimer(time.Duration(len(raw)) * 800 * time.Millisecond / (1 << 20))
								defer timer.Stop()
								select {
								case <-ctx.Done():
									return ctx.Err()
								case <-timer.C:
								}
								return f.node.store.Put(ctx, d, int64(len(raw)), bytes.NewReader(raw))
							})
							if err != nil {
								b.Error(err)
							}
						})
					}
					close(start)
					pulls.Wait()
					for _, d := range f.keys {
						if err := f.node.store.Delete(d); err != nil {
							b.Fatal(err)
						}
					}
				}
				b.ReportMetric(float64(upstream.Load())/float64(b.N), "upstream-B/op")
			})
		}
	}
}

func TestIndependentLayersOverlapAndRetryMissingWork(t *testing.T) {
	t.Run("healthy", func(t *testing.T) { checkLayerOverlap(t, false) })
	t.Run("failed owner", func(t *testing.T) { checkLayerOverlap(t, true) })
}

func checkLayerOverlap(t *testing.T, fail bool) {
	t.Helper()
	type request struct {
		owner      string
		key        digest.Digest
		start, end time.Duration
	}
	arrivals := make(chan request, 8)
	intervals := make(chan request, 8)
	release := make(chan struct{})
	start := time.Now()
	var requests atomic.Int64
	f := newLayerFixture(t, 4, 2, func(w http.ResponseWriter, r *http.Request, owner string, d digest.Digest, raw []byte) {
		requests.Add(1)
		req := request{owner: owner, key: d, start: time.Since(start)}
		defer func() { req.end = time.Since(start); intervals <- req }()
		w.Header().Set("Docker-Content-Digest", d.String())
		w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		const prefix = 1024
		_, _ = w.Write(raw[:prefix])
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		req.start = time.Since(start)
		arrivals <- req
		select {
		case <-r.Context().Done():
			return
		case <-release:
		}
		_, _ = w.Write(raw[prefix:])
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	m := download.New(4)
	defer m.Close()
	results := make(chan error, len(f.keys))
	for _, d := range f.keys {
		go func() {
			results <- f.pull(ctx, m, d, func(context.Context) error { return errors.New("unexpected registry fallback") })
		}()
	}
	seen := make(map[string]bool)
	for len(seen) < 2 {
		select {
		case req := <-arrivals:
			seen[req.owner] = true
		case <-ctx.Done():
			t.Fatal("the two owners did not overlap", seen)
		}
	}
	if fail {
		failed := f.servers["owner-0"]
		failed.CloseClientConnections()
		failed.Close()
	}
	close(release)
	for range f.keys {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	accepted := make(map[digest.Digest]int)
	rejected := make(map[digest.Digest]int)
	for range requests.Load() {
		var req request
		select {
		case req = <-intervals:
		case <-ctx.Done():
			t.Fatal("missing transfer timeline")
		}
		t.Logf("%s %.3fs–%.3fs %s", req.owner, req.start.Seconds(), req.end.Seconds(), req.key)
		if !fail || req.owner == "owner-1" {
			accepted[req.key]++
		} else {
			rejected[req.key]++
		}
	}
	for _, d := range f.keys {
		if accepted[d] != 1 || rejected[d] > 1 {
			t.Fatal("retried completed layer or failure", d, accepted[d], rejected[d])
		}
		file, err := f.node.store.Read(d)
		if err != nil {
			t.Fatal(err)
		}
		got, err := digest.FromReader(file)
		if err = errors.Join(err, file.Close()); err != nil || got != d {
			t.Fatal(got, d, err)
		}
	}
}

func TestCancellationWhilePeerSlotsAreFull(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := newLayerFixture(t, 4, 1, func(w http.ResponseWriter, r *http.Request, _ string, d digest.Digest, raw []byte) {
		w.Header().Set("Docker-Content-Digest", d.String())
		w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		_, _ = w.Write(raw[:1024])
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		<-r.Context().Done()
	})
	root := t.TempDir()
	index, err := metadata.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := index.Close(); err != nil {
			t.Error(err)
		}
	})
	f.node.store, err = cas.OpenWithQuota(root, index, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	m := download.New(4)
	defer m.Close()
	var callers sync.WaitGroup
	fallbacks := atomic.Int64{}
	fallback := func(context.Context) error { fallbacks.Add(1); return errors.New("unexpected fallback") }
	for _, d := range f.keys[:3] {
		callers.Go(func() { _ = f.pull(ctx, m, d, fallback) })
	}
	until := func(ok func() bool) {
		t.Helper()
		for !ok() {
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			time.Sleep(time.Millisecond)
		}
	}
	temp := filepath.Join(root, "tmp")
	until(func() bool { files, e := os.ReadDir(temp); return e == nil && len(files) == 3 })
	fourth, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan error, 1)
	go func() { result <- f.pull(fourth, m, f.keys[3], fallback) }()
	until(func() bool {
		s := &f.node.selector
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.capacity != nil
	})
	stop()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	until(func() bool { return m.Active() == 3 })
	cancel()
	callers.Wait()
	m.Close()
	if fallbacks.Load() != 0 || m.Active() != 0 {
		t.Fatal("canceled work leaked or used registry")
	}
	files, err := os.ReadDir(temp)
	if err != nil || len(files) != 0 {
		t.Fatal("temporary files", files, err)
	}
	data := bytes.Repeat([]byte{9}, 1<<20)
	if err = f.node.store.Put(t.Context(), digest.FromBytes(data), int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatalf("quota was not released: %v", err)
	}
}
