package registry

import (
	"context"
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

func TestRegistry(t *testing.T) {
	dir := t.TempDir()
	users, acl := filepath.Join(dir, "users"), filepath.Join(dir, "acl")
	hash, err := bcrypt.GenerateFromPassword([]byte("test"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(users, append([]byte("dev:"), hash...), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(acl, []byte("users: {dev: {pull: ['corp/team/*']}}"), 0600); err != nil {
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
	defer func() {
		if err := idx.Close(); err != nil {
			t.Error(err)
		}
	}()
	store, err := cas.Open(dir, idx)
	if err != nil {
		t.Fatal(err)
	}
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
