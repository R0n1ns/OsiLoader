//go:build e2e && linux

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"golang.org/x/crypto/bcrypt"
	"osiServ/internal/app"
	"osiServ/internal/config"
	"osiServ/internal/domain"
	"osiServ/internal/gossip"
	"osiServ/internal/peer"
)

func image(t *testing.T, data []byte) (map[string][]byte, []byte) {
	return groupedImage(t, [][][]byte{{data}})
}

func groupedImage(t *testing.T, groups [][][]byte) (map[string][]byte, []byte) {
	t.Helper()
	objects := make(map[string][]byte)
	var diffIDs, layers, history []string
	file := 0
	for _, group := range groups {
		var layer, packed bytes.Buffer
		tw := tar.NewWriter(&layer)
		for _, data := range group {
			name, mode := fmt.Sprintf("payload-%d", file), int64(0644)
			if file == 0 {
				name, mode = "hello", 0755
			}
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(data); err != nil {
				t.Fatal(err)
			}
			file++
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(&packed)
		if _, err := gz.Write(layer.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		diffIDs = append(diffIDs, strconv.Quote(digest.FromBytes(layer.Bytes()).String()))
		blob := digest.FromBytes(packed.Bytes()).String()
		objects[blob] = packed.Bytes()
		layers = append(layers, fmt.Sprintf(`{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":%d,"digest":%q}`, packed.Len(), blob))
		history = append(history, `{"created_by":"osiServ test"}`)
	}
	cfg := []byte(fmt.Sprintf(`{"architecture":%q,"os":"linux","config":{"Cmd":["/hello"]},"rootfs":{"type":"layers","diff_ids":[%s]},"history":[%s]}`, runtime.GOARCH, strings.Join(diffIDs, ","), strings.Join(history, ",")))
	conf := digest.FromBytes(cfg).String()
	objects[conf] = cfg
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":%d,"digest":%q},"layers":[%s]}`, domain.DockerManifest, len(cfg), conf, strings.Join(layers, ","))
	return objects, []byte(manifest)
}

func TestEnginePull(t *testing.T) {
	engine := os.Getenv("OSISERV_ENGINE")
	if engine != "docker" && engine != "podman" {
		t.Fatal("set OSISERV_ENGINE to docker or podman")
	}
	binary, err := os.ReadFile(os.Getenv("OSISERV_HELLO"))
	if err != nil {
		t.Fatal(err)
	}
	objects, manifest := image(t, binary)
	parallel := make(map[string]*parallelFixture)
	if os.Getenv("OSISERV_PEER_CERTS") != "" {
		for _, layers := range []int{1, 4} {
			for _, owners := range []int{1, 2} {
				name := fmt.Sprintf("layers-%d-%d", layers, owners)
				parallel[name] = newParallelFixture(t, binary, layers, owners)
			}
		}
	}
	var gets, transferred atomic.Int64
	fixture := func(private bool) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if private && (!ok || user != "robot" || pass != "service") {
				w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
				w.WriteHeader(401)
				return
			}
			if !private && ok {
				t.Error("unexpected public credentials")
			}
			parts := strings.Split(r.URL.Path, "/")
			if len(parts) > 3 {
				if asset := parallel[parts[3]]; asset != nil {
					asset.serve(w, r)
					return
				}
			}
			if strings.Contains(r.URL.Path, "/manifests/") {
				w.Header().Set("Content-Type", domain.DockerManifest)
				w.Header().Set("Docker-Content-Digest", digest.FromBytes(manifest).String())
				_, _ = w.Write(manifest)
				return
			}
			d := filepath.Base(r.URL.Path)
			b, ok := objects[d]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Docker-Content-Digest", d)
			w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			if r.Method == "GET" {
				gets.Add(1)
				n, e := w.Write(b)
				if e != nil {
					t.Error(e)
				}
				transferred.Add(int64(n))
			}
		}))
	}
	public, private := fixture(false), fixture(true)
	defer public.Close()
	defer private.Close()
	root := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := write("fixture.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: public.Certificate().Raw}))
	hash, err := bcrypt.GenerateFromPassword([]byte("test-only"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	// Keep allocated ports reserved until all nodes have their addresses.
	var reservations []net.Listener
	t.Cleanup(func() {
		for _, l := range reservations {
			_ = l.Close()
		}
	})
	addr := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		reservations = append(reservations, l)
		return l.Addr().String()
	}
	var c config.Config
	c.Admin.Listen = addr()
	c.ShutdownTimeout = 5 * time.Second
	host := addr()
	certs := os.Getenv("OSISERV_CERTS")
	c.Proxy = &config.Proxy{Listen: host, Storage: filepath.Join(root, "data"), CertFile: filepath.Join(certs, "server.crt"), KeyFile: filepath.Join(certs, "server.key"), UsersFile: write("users", append([]byte("tester:"), hash...)), ACLFile: write("acl", []byte("users: {tester: {pull: ['hub/team/*','corp/team/*']}}")), Registries: map[string]config.Registry{
		"hub":  {Endpoint: public.URL, CAFile: ca},
		"corp": {Endpoint: private.URL, CAFile: ca, CredentialsFile: write("service", []byte(`{"username":"robot","password":"service"}`))},
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	nodes := []config.Config{c}
	if dir := os.Getenv("OSISERV_PEER_CERTS"); dir != "" {
		secret := make([]byte, 32)
		_, _ = rand.Read(secret)
		path := write("gossip", []byte(base64.StdEncoding.EncodeToString(secret)))
		nodes = nil
		endpoints := map[string]string{"node-01": addr(), "node-02": addr(), "node-03": addr()}
		seed := addr()
		for i := 1; i <= 3; i++ {
			node := c
			id := fmt.Sprintf("node-%02d", i)
			node.Node.ID = id
			node.Admin.Listen = addr()
			proxy := *c.Proxy
			proxy.Listen = addr()
			proxy.Storage = filepath.Join(root, id)
			node.Proxy = &proxy
			node.Gossip = &gossip.Config{SecretFile: path, Bind: seed}
			if i > 1 {
				node.Gossip.Bind = "127.0.0.1:0"
				node.Gossip.Seeds = []string{seed}
			}
			node.Peer = &peer.Config{Listen: endpoints[id], CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, id+".crt"), KeyFile: filepath.Join(dir, id+".key"), Nodes: map[string]string{}}
			for name, endpoint := range endpoints {
				if name != id {
					node.Peer.Nodes[name] = endpoint
				}
			}
			nodes = append(nodes, node)
		}
	}
	for _, l := range reservations {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	reservations = nil
	start := func(nodes []config.Config) func() {
		var stops []func()
		stopAll := func() {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			stops = nil
		}
		t.Cleanup(stopAll)
		for _, node := range nodes {
			child, stop := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- app.Run(child, node, slog.Default()) }()
			stops = append(stops, func() {
				stop()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			for i := 0; ; i++ {
				r, e := http.Get("http://" + node.Admin.Listen + "/readyz")
				if e == nil {
					_ = r.Body.Close()
					if r.StatusCode == 200 {
						break
					}
				}
				if i >= 200 {
					t.Fatal("not ready", node.Node.ID)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		return stopAll
	}
	stopAll := start(nodes)
	defer func() { stopAll() }()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, engine, args...)
		cmd.Env = append(os.Environ(), "DOCKER_CONFIG="+root, "REGISTRY_AUTH_FILE="+filepath.Join(root, "auth.json"))
		if args[0] == "login" {
			cmd.Stdin = strings.NewReader("test-only\n")
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %s %s %v", args, stderr.String(), out, err)
		}
		return strings.TrimSpace(string(out))
	}
	for _, node := range nodes {
		host := node.Proxy.Listen
		run("login", "-u", "tester", "--password-stdin", host)
		for _, alias := range []string{"hub", "corp"} {
			name := host + "/" + alias + "/team/demo:v1"
			run("pull", name)
			digests := run("image", "inspect", "--format", "{{json .RepoDigests}}", name)
			var refs []string
			if json.Unmarshal([]byte(digests), &refs) != nil || !strings.Contains(digests, digest.FromBytes(manifest).String()) {
				t.Fatal(digests)
			}
			if out := run("run", "--rm", "--network=none", name); out != "osiServ pull successful" {
				t.Fatal(out)
			}
			run("image", "rm", name)
			t.Log(node.Node.ID, alias, digests, gets.Load())
		}
		for key := range objects {
			d := digest.Digest(key)
			data, err := os.ReadFile(filepath.Join(node.Proxy.Storage, "blobs", "sha256", d.Encoded()[:2], d.Encoded()))
			if err != nil || digest.FromBytes(data) != d {
				t.Fatal(node.Node.ID, "CAS mismatch", d, err)
			}
		}
		if gets.Load() != 2 {
			t.Fatal("expected one layer and one configuration download", gets.Load())
		}
	}
	var size int64
	for _, b := range objects {
		size += int64(len(b))
	}
	if transferred.Load() != size {
		t.Fatal("registry journal mismatch")
	}
	for i, node := range nodes {
		resp, e := http.Get("http://" + node.Admin.Listen + "/metrics")
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if e != nil || resp.StatusCode != 200 {
			t.Fatal(e, resp.StatusCode)
		}
		expected := map[string]int64{"osiserv_cache_bytes": size, "osiserv_members": int64(len(nodes))}
		for _, source := range []string{"registry", "peer"} {
			key := `osiserv_received_bytes_total{source="` + source + `"}`
			expected[key] = 0
			if (i == 0) == (source == "registry") {
				expected[key] = size
			}
		}
		for _, line := range strings.Split(string(data), "\n") {
			name, value, _ := strings.Cut(line, " ")
			if want, ok := expected[name]; ok {
				got, e := strconv.ParseFloat(value, 64)
				if e != nil || got != float64(want) {
					t.Fatal(node.Node.ID, line, want)
				}
				t.Log(node.Node.ID, line)
				delete(expected, name)
			}
		}
		if len(expected) != 0 {
			t.Fatal("missing metrics", expected)
		}
	}
	if len(parallel) > 0 {
		checkParallelPulls(t, ctx, nodes, parallel, run, engine)
	}

	stopAll()
	isolated := nodes[0]
	isolated.Peer = nil
	isolated.Gossip = nil
	stopAll = start([]config.Config{isolated})
	image := isolated.Proxy.Listen + "/corp/team/demo:v1"
	run("pull", image)
	run("image", "rm", image)
	stopAll()
	private.Close()
	stopAll = start(nodes)
	pinned := nodes[len(nodes)-1].Proxy.Listen + "/corp/team/demo@" + digest.FromBytes(manifest).String()
	run("pull", pinned)
	if out := run("run", "--rm", "--network=none", pinned); out != "osiServ pull successful" {
		t.Fatal(out)
	}
	run("image", "rm", pinned)
	t.Log("restart and offline digest pull", pinned)
}
