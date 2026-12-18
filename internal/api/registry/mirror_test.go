package registry

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/domain"
	"osiServ/internal/download"
	upstream "osiServ/internal/registry"
)

func TestDockerHubMirror(t *testing.T) {
	const data = "cacheable layer"
	d := digest.FromString(data)
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"digest":%q,"size":42,"mediaType":%q}]}`,
		domain.DockerList, d, domain.DockerManifest)
	manifestDigest := digest.FromString(manifest)
	var requests, bodies, status atomic.Int64
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
			t.Error("mirror forwarded client routing or identity")
		}
		if code := status.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		switch r.URL.Path {
		case "/v2/library/busybox/manifests/latest", "/v2/library/busybox/manifests/" + manifestDigest.String():
			if r.Header.Get("Accept") != domain.DockerList {
				t.Error("manifest negotiation was lost")
			}
			w.Header().Set("Content-Type", domain.DockerList)
			_, _ = io.WriteString(w, manifest)
		case "/v2/library/busybox/blobs/" + d.String():
			w.Header().Set("Docker-Content-Digest", d.String())
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			if r.Method == http.MethodGet {
				bodies.Add(1)
				_, _ = io.WriteString(w, data)
			}
		default:
			t.Errorf("unexpected upstream path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer registry.Close()
	pool := x509.NewCertPool()
	pool.AddCert(registry.Certificate())
	src, err := upstream.New(map[string]upstream.Upstream{"hub": {Endpoint: registry.URL, Roots: pool}})
	if err != nil {
		t.Fatal(err)
	}
	defer src.CloseIdleConnections()
	access, proofs, store := registryFixture(t)
	manager := download.New(1)
	defer manager.Close()
	if err = proofs.ConfigureProofs(map[string]string{"hub": registry.URL}); err != nil {
		t.Fatal(err)
	}
	h := Handler{Access: access, Proofs: proofs, Source: &fake{}, Store: store, Downloads: manager}
	mirror := h.DockerHubMirror(src, []string{"library/busybox"})
	call := func(handler Handler, method, url string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, url, nil)
		r.Header.Set("Accept", domain.DockerList)
		r.SetBasicAuth("client", "test-only")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, url, w.Code, want)
		}
		return w
	}
	const base = "https://mirror/v2/"
	blob := base + "library/busybox/blobs/" + d.String()
	call(mirror, "GET", base, 200)
	call(mirror, "GET", "http://mirror/v2/", 403)
	call(mirror, "POST", base+"library/busybox/blobs/uploads/", 405)
	call(mirror, "GET", base+"corp/team/private/blobs/"+d.String(), 403)
	call(mirror, "GET", base+"library/unknown/manifests/latest", 403)
	call(h, "GET", base+"library/busybox/manifests/latest", 401)
	if requests.Load() != 0 {
		t.Fatal("negative request reached upstream")
	}
	w := call(mirror, "GET", base+"busybox/manifests/latest?ns=docker.io", 200)
	if w.Body.String() != manifest || w.Header().Get("Docker-Content-Digest") != manifestDigest.String() {
		t.Fatal("mirror changed the upstream manifest")
	}
	w = call(mirror, "HEAD", base+"library/busybox/manifests/"+manifestDigest.String(), 200)
	if w.Body.Len() != 0 || w.Header().Get("Content-Type") != domain.DockerList {
		t.Fatal("invalid index HEAD")
	}
	call(mirror, "HEAD", blob, 200)
	for range 2 {
		if call(mirror, "GET", blob, 200).Body.String() != data {
			t.Fatal("wrong layer")
		}
	}
	if bodies.Load() != 1 {
		t.Fatal("expected one layer body from upstream", bodies.Load())
	}
	repo := domain.Repository{Alias: "hub", Path: "library/busybox"}
	if err := proofs.SaveProof(repo, "blob/"+d.String(), []byte(fmt.Sprint(len(data)))); err != nil {
		t.Fatal(err)
	}
	status.Store(401)
	call(mirror, "GET", blob, 403)
	status.Store(503)
	call(mirror, "GET", blob, 502)
	if bodies.Load() != 1 {
		t.Fatal("failed authorization reached the blob GET")
	}
	file, err := store.Read(d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if got, err := digest.FromReader(file); err != nil || got != d {
		t.Fatal(got, err)
	}
}

func TestMirrorRejectsPrivateDigestEvenWhenCached(t *testing.T) {
	_, _, store := registryFixture(t)
	const data = "private content"
	d := digest.FromString(data)
	if err := store.Put(context.Background(), d, int64(len(data)), strings.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	mirror := (Handler{Store: store}).DockerHubMirror(nil, []string{"library/busybox"})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://mirror/v2/private/app/blobs/"+d.String(), nil)
	mirror.ServeHTTP(w, r)
	if w.Code != 403 || strings.Contains(w.Body.String(), data) {
		t.Fatal(w.Code, w.Body)
	}
}
