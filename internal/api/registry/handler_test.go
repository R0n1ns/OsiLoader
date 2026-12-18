package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	"golang.org/x/crypto/bcrypt"
	"osiServ/internal/auth"
	"osiServ/internal/domain"
	"osiServ/internal/download"
	upstream "osiServ/internal/registry"
	"osiServ/internal/storage/cas"
	"osiServ/internal/storage/metadata"
)

type fake struct {
	data, manifest string
	gets           int
	status         int
	headStatus     int
}

func (f *fake) Manifest(_ context.Context, _ domain.Reference, _ string, _ bool) (*http.Response, error) {
	if f.status != 0 {
		return nil, upstream.StatusError(f.status)
	}
	return &http.Response{Header: http.Header{"Content-Type": {domain.DockerManifest}}, Body: io.NopCloser(strings.NewReader(f.manifest))}, nil
}
func (f *fake) Blob(_ context.Context, repo domain.Repository, d digest.Digest, head bool) (*http.Response, error) {
	if head && f.headStatus != 0 {
		return nil, upstream.StatusError(f.headStatus)
	}
	if repo.Path != "team/app" {
		return nil, upstream.StatusError(404)
	}
	b := ""
	if !head {
		f.gets++
		if f.status != 0 {
			return nil, upstream.StatusError(f.status)
		}
		b = f.data
	}
	return &http.Response{StatusCode: 200, ContentLength: int64(len(f.data)), Body: io.NopCloser(strings.NewReader(b))}, nil
}

func registryFixture(t *testing.T) (*auth.Access, *metadata.Index, *cas.Store) {
	t.Helper()
	dir := t.TempDir()
	users, acl := filepath.Join(dir, "users"), filepath.Join(dir, "acl")
	hash, err := bcrypt.GenerateFromPassword([]byte("test"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(users, []byte(fmt.Sprintf("dev:%s\nlimited:%s\n", hash, hash)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(acl, []byte("users: {dev: {pull: ['corp/team/*', 'backup/team/*']}}"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := auth.Load(users, acl)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := metadata.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := idx.Close(); err != nil {
			t.Error(err)
		}
	})
	store, err := cas.Open(dir, idx)
	if err != nil {
		t.Fatal(err)
	}
	return a, idx, store
}

func TestRegistry(t *testing.T) {
	a, idx, store := registryFixture(t)
	var err error
	src := &fake{data: "abcdef"}
	d := digest.FromString(src.data)
	manager := download.New(2)
	defer manager.Close()
	if err = idx.ConfigureProofs(map[string]string{"corp": "test"}); err != nil {
		t.Fatal(err)
	}
	h := Handler{Proofs: idx, Access: a, Source: src, Store: store, Downloads: manager}
	call := func(method, path, rg string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://localhost"+path, nil)
		if rg != "anonymous" {
			r.SetBasicAuth("dev", "test")
		}
		if rg != "" {
			r.Header.Set("Range", rg)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s got %d want %d %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	call("GET", "/v2/", "anonymous", 401)
	call("GET", "/v2/", "", 200)
	call("DELETE", "/v2/", "", 405)
	for path, status := range map[string]int{"/": 404, "/v2/a": 404, "/v2/a/b": 404, "/v2/a/../blobs/d": 400, "/v2/corp/team/app/blobs/bad": 400, "/v2/corp/team/app/manifests/sha256:bad": 400, "/v2/corp/team/app/tags/list": 404} {
		call("GET", path, "", status)
	}
	path := "/v2/corp/team/app/blobs/" + d.String()
	if w := call("HEAD", path, "", 200); w.Body.Len() != 0 || w.Header().Get("Content-Length") != "6" || src.gets != 0 {
		t.Fatal("HEAD downloaded bytes")
	}
	if w := call("GET", path, "", 200); w.Body.String() != src.data || w.Header().Get("Docker-Content-Digest") != d.String() {
		t.Fatal("blob mismatch")
	}
	if w := call("GET", path, "bytes=2-4", 206); w.Body.String() != "cde" {
		t.Fatal("range mismatch")
	}
	call("GET", path, "bytes=10-", 416)
	call("GET", strings.Replace(path, "team/app", "team/other", 1), "", 404)
	call("GET", strings.Replace(path, "team/app", "private/app", 1), "", 403)
	if src.gets != 1 {
		t.Fatal("duplicate download")
	}
	t.Run("concurrent cold miss", func(t *testing.T) {
		if err := store.Delete(d); err != nil {
			t.Fatal(err)
		}
		probe := &countingSource{fake: src}
		handler := h
		handler.Source = probe
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				r := httptest.NewRequest("GET", "https://localhost"+path, nil)
				r.SetBasicAuth("dev", "test")
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != 200 || w.Body.String() != src.data {
					t.Error(w.Code, w.Body.String())
				}
			})
		}
		wg.Wait()
		if probe.downloads.Load() != 1 || probe.checks.Load() != 100 {
			t.Fatal(probe.downloads.Load(), probe.checks.Load())
		}
	})
	m := "/v2/corp/team/app/manifests/"
	for _, size := range []int{1, 2} {
		src.manifest = fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":"%s","size":%d,"mediaType":"application/json"},"layers":[]}`, d, size)
		if w := call("GET", m+"latest", "", 200); w.Body.String() != src.manifest {
			t.Fatal("stale tag")
		}
		if w := call("HEAD", m+digest.FromString(src.manifest).String(), "", 200); w.Body.Len() != 0 {
			t.Fatal("HEAD body")
		}
	}
	immutable := m + digest.FromString(src.manifest).String()
	src.status, src.headStatus = 503, 503
	if w := call("GET", immutable, "", 200); w.Body.String() != src.manifest {
		t.Fatal("offline bytes")
	}
	call("GET", m+"latest", "", 502)
	call("GET", path, "", 200)
	call("GET", strings.Replace(path, "team/app", "team/other", 1), "", 502)
	call("GET", path, "anonymous", 401)
	call("GET", strings.Replace(path, "team/app", "private/app", 1), "", 403)
	src.status, src.headStatus = 403, 403
	call("GET", immutable, "", 403)
	call("GET", path, "", 403)
	src.status, src.headStatus = 503, 503
	call("GET", immutable, "", 502)
	call("GET", path, "", 502)
	src.status, src.headStatus = 0, 0
	call("GET", m+d.String(), "", 502)
	src.manifest = "{}"
	call("GET", m+"latest", "", 502)
	if err := store.Delete(d); err != nil {
		t.Fatal(err)
	}
	small, err := cas.OpenWithQuota(t.TempDir(), idx, 5)
	if err != nil {
		t.Fatal(err)
	}
	h.Store = small
	call("GET", path, "", 507)
	h.Store = store
	src.data = "broken"
	call("GET", path, "", 502)
	for status, want := range map[int]int{403: 403, 404: 404, 429: 429, 500: 502} {
		src.status = status
		before := src.gets
		start := time.Now()
		call("GET", path, "", want)
		attempts := 1
		if status == 500 {
			attempts = 3
		}
		if src.gets-before != attempts || time.Since(start) > 5*time.Second {
			t.Fatal("unbounded retry", status, src.gets-before)
		}
		call("GET", m+"latest", "", want)
	}
}

func TestAccept(t *testing.T) {
	for header, want := range map[string]bool{"*/*": true, "application/*": true, "application/json": false, "bad": false, "*/*," + domain.DockerManifest + ";q=0": false, domain.DockerManifest: true} {
		if accepts(header, domain.DockerManifest) != want {
			t.Error(header)
		}
	}
}

type countingSource struct {
	*fake
	downloads, checks atomic.Int32
}

func (s *countingSource) Blob(_ context.Context, _ domain.Repository, _ digest.Digest, head bool) (*http.Response, error) {
	data := ""
	if head {
		s.checks.Add(1)
	} else {
		s.downloads.Add(1)
		data = s.data
	}
	return &http.Response{StatusCode: 200, ContentLength: int64(len(s.data)), Body: io.NopCloser(strings.NewReader(data))}, nil
}

type failoverSource struct {
	fake
	started, release chan struct{}
	backupGets       atomic.Int32
}

func (s *failoverSource) Blob(ctx context.Context, repo domain.Repository, d digest.Digest, head bool) (*http.Response, error) {
	if head {
		return s.fake.Blob(ctx, repo, d, true)
	}
	if repo.Alias == "corp" {
		close(s.started)
		select {
		case <-s.release:
			return nil, upstream.StatusError(404)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.backupGets.Add(1)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s.data))}, nil
}

func TestDownloadAdmissionAndAliasFailover(t *testing.T) {
	a, idx, store := registryFixture(t)
	if err := idx.ConfigureProofs(map[string]string{"corp": "primary", "backup": "secondary"}); err != nil {
		t.Fatal(err)
	}
	src := &failoverSource{fake: fake{data: "shared"}, started: make(chan struct{}), release: make(chan struct{})}
	manager := download.NewWithLimits(2, 3, 25)
	defer manager.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	h := Handler{Access: a, Store: store, Proofs: idx, Downloads: manager, Source: src}
	pull := func(alias, user string, d digest.Digest) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://localhost/v2/"+alias+"/team/app/blobs/"+d.String(), nil).WithContext(ctx)
		r.SetBasicAuth(user, "test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	d := digest.FromString(src.data)
	primary, backup := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	go func() { primary <- pull("corp", "dev", d) }()
	select {
	case <-src.started:
	case w := <-primary:
		t.Fatalf("primary completed early: %d %s", w.Code, w.Body)
	case <-ctx.Done():
		t.Fatal("primary did not start")
	}
	wait := func(ok func() bool) {
		t.Helper()
		for !ok() {
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			time.Sleep(time.Millisecond)
		}
	}
	go func() { backup <- pull("backup", "dev", d) }()
	wait(func() bool { return manager.Waiting() == 1 })
	if w := pull("backup", "limited", d); w.Code != 403 {
		t.Fatalf("unauthorized response %d", w.Code)
	}
	close(src.release)
	if w := <-primary; w.Code != 404 {
		t.Fatalf("primary status %d", w.Code)
	}
	if w := <-backup; w.Code != 200 || w.Body.String() != src.data || src.backupGets.Load() != 1 {
		t.Fatalf("backup response %d body %q, GET count %d", w.Code, w.Body.String(), src.backupGets.Load())
	}
	// Keep both slots and three queued keys occupied after the shared pull.
	var clients sync.WaitGroup
	blocker := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for i := range 5 {
		clients.Go(func() { _ = manager.Do(ctx, digest.FromString(fmt.Sprint(i)), blocker) })
	}
	wait(func() bool { return manager.Active() == 2 && manager.Queued() == 3 })
	if w := pull("backup", "dev", digest.FromString("overflow")); w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("overflow returned %d with headers %v", w.Code, w.Header())
	}
	cancel()
	clients.Wait()
}

type disconnectedWriter struct {
	*httptest.ResponseRecorder
	attempted bool
	deadline  time.Time
}

func (w *disconnectedWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}
func (w *disconnectedWriter) Write([]byte) (int, error) {
	w.attempted = !w.deadline.IsZero()
	return 0, io.ErrClosedPipe
}
func TestDisconnectedReaderReleasesBlob(t *testing.T) {
	a, _, store := registryFixture(t)
	src := &fake{data: "download"}
	d := digest.FromString(src.data)
	if err := store.Put(t.Context(), d, int64(len(src.data)), strings.NewReader(src.data)); err != nil {
		t.Fatal(err)
	}
	h := Handler{Access: a, Source: src, Store: store}
	r := httptest.NewRequest("GET", "https://localhost/v2/corp/team/app/blobs/"+d.String(), nil)
	r.SetBasicAuth("dev", "test")
	w := &disconnectedWriter{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, r)
	if !w.attempted || !w.deadline.IsZero() {
		t.Fatal("response write deadline was not applied and cleared")
	}
	if err := store.Delete(d); err != nil {
		t.Fatalf("file still held after disconnect: %v", err)
	}
}

type peerSlotCancellation struct{ cancel context.CancelFunc }

func (p peerSlotCancellation) TryFetch(context.Context, digest.Digest, int64) bool {
	p.cancel()
	return false
}

func TestCanceledPeerWaitDoesNotStartRegistryDownload(t *testing.T) {
	_, _, store := registryFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source := &fake{data: "test"}
	h := Handler{Store: store, Source: source, Peers: peerSlotCancellation{cancel}}
	repo := domain.Repository{Alias: "corp", Path: "team/app"}
	err := h.fetch(ctx, repo, digest.FromString(source.data), int64(len(source.data)))
	if !errors.Is(err, context.Canceled) || source.gets != 0 {
		t.Fatalf("canceled fetch returned %v with %d registry GETs", err, source.gets)
	}
}
