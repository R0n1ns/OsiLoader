//go:build e2e && linux

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/config"
	"osiServ/internal/domain"
)

type parallelFixture struct {
	objects  map[string][]byte
	manifest []byte
	config   string
	layers   []string
	owners   int
	gets     atomic.Int64
}

func newParallelFixture(t *testing.T, binary []byte, count, owners int) *parallelFixture {
	t.Helper()
	marker := make([]byte, 16)
	_, _ = rand.Read(marker)
	files := [][]byte{binary, marker}
	for range 3 {
		raw := make([]byte, 256<<10)
		_, _ = rand.Read(raw)
		files = append(files, raw)
	}
	groups := [][][]byte{files}
	if count == 4 {
		groups = [][][]byte{files[:2], files[2:3], files[3:4], files[4:5]}
	}
	objects, manifest := groupedImage(t, groups)
	var body struct {
		Config struct{ Digest string }
		Layers []struct{ Digest string }
	}
	if err := json.Unmarshal(manifest, &body); err != nil {
		t.Fatal(err)
	}
	f := &parallelFixture{objects: objects, manifest: manifest, config: body.Config.Digest, owners: owners}
	for _, layer := range body.Layers {
		f.layers = append(f.layers, layer.Digest)
	}
	return f
}

func (f *parallelFixture) serve(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "/manifests/") {
		w.Header().Set("Content-Type", domain.DockerManifest)
		w.Header().Set("Docker-Content-Digest", digest.FromBytes(f.manifest).String())
		_, _ = w.Write(f.manifest)
		return
	}
	name := filepath.Base(r.URL.Path)
	raw, ok := f.objects[name]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Docker-Content-Digest", name)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	if r.Method == http.MethodGet {
		f.gets.Add(1)
		_, _ = w.Write(raw)
	}
}

func checkParallelPulls(t *testing.T, ctx context.Context, nodes []config.Config, fixtures map[string]*parallelFixture, run func(...string) string, engine string) {
	t.Helper()
	root, err := os.ReadFile(filepath.Join(os.Getenv("OSISERV_CERTS"), "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		t.Fatal("invalid fixture CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	receiver := nodes[2]
	const sent = `osiserv_sent_bytes_total{destination="peer"}`
	names := make([]string, 0, len(fixtures))
	for name := range fixtures {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, repo := range names {
		f := fixtures[repo]
		events := readPeerMetric(t, ctx, client, receiver.Admin.Listen, "osiserv_events_total")
		seeded := int64(0)
		seed := func(owner int, d string) {
			t.Helper()
			address := "https://" + nodes[owner].Proxy.Listen + "/v2/corp/team/" + repo + "/blobs/" + d
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth("tester", "test-only")
			r, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := digest.FromReader(r.Body)
			closeErr := r.Body.Close()
			if err != nil || closeErr != nil || r.StatusCode != http.StatusOK || got.String() != d {
				t.Fatal(repo, d, r.StatusCode, got, err, closeErr)
			}
			seeded++
		}
		seed(0, f.config)
		for i, key := range f.layers {
			seed(i%f.owners, key)
		}
		if len(f.layers) == 1 && f.owners == 2 {
			seed(1, f.layers[0])
		}
		// A periodic snapshot also recovers a seed whose gossip event is lost.
		for until := time.Now().Add(34 * time.Second); time.Now().Before(until); {
			if readPeerMetric(t, ctx, client, receiver.Admin.Listen, "osiserv_events_total") >= events+seeded {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		beforeGets := f.gets.Load()
		beforeSent := [2]int64{readPeerMetric(t, ctx, client, nodes[0].Admin.Listen, sent), readPeerMetric(t, ctx, client, nodes[1].Admin.Listen, sent)}
		ref := receiver.Proxy.Listen + "/corp/team/" + repo + ":v1"
		start := time.Now()
		run("pull", ref)
		elapsed := time.Since(start)
		if f.gets.Load() != beforeGets {
			t.Fatalf("%s used upstream for a cached layer", repo)
		}
		if got := run("image", "inspect", "--format", "{{json .RepoDigests}}", ref); !strings.Contains(got, digest.FromBytes(f.manifest).String()) {
			t.Fatal(repo, got)
		}
		if got := run("run", "--rm", "--network=none", ref); got != "osiServ pull successful" {
			t.Fatal(repo, got)
		}
		run("image", "rm", ref)
		var want int64
		for d, raw := range f.objects {
			want += int64(len(raw))
			hash := digest.Digest(d)
			body, e := os.ReadFile(filepath.Join(receiver.Proxy.Storage, "blobs", "sha256", hash.Encoded()[:2], hash.Encoded()))
			if e != nil || digest.FromBytes(body) != hash {
				t.Fatal(repo, d, e)
			}
		}
		first := readPeerMetric(t, ctx, client, nodes[0].Admin.Listen, sent) - beforeSent[0]
		second := readPeerMetric(t, ctx, client, nodes[1].Admin.Listen, sent) - beforeSent[1]
		if first+second != want || len(f.layers) == 4 && f.owners == 2 && (first <= 0 || second <= 0) {
			t.Fatal(repo, first, second, want)
		}
		t.Logf("parallel fixture engine=%s layers=%d owners=%d pull=%s peer_bytes=(%d,%d) upstream_delta=0", engine, len(f.layers), f.owners, elapsed, first, second)
	}
}

func readPeerMetric(t *testing.T, ctx context.Context, client *http.Client, admin, key string) int64 {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+admin+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if err != nil || closeErr != nil || resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode, err, closeErr)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		name, val, _ := strings.Cut(line, " ")
		if name != key {
			continue
		}
		v, err := strconv.ParseFloat(val, 64)
		if err != nil {
			t.Fatal(err)
		}
		return int64(v)
	}
	return 0
}
