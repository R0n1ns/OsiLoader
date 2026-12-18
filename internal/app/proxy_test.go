package app

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"golang.org/x/crypto/bcrypt"
	"osiServ/internal/config"
	"osiServ/internal/gossip"
	"osiServ/internal/peer"
)

func address(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestProxy(t *testing.T) {
	c, err := config.Load("../../configs/proxy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var gets atomic.Int32
	data := "hello"
	d := digest.FromString(data)
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "robot" || p != "upstream" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/v2/team/app/blobs/"+d.String() {
			t.Error(r.URL.Path)
		}
		w.Header().Set("Content-Length", "5")
		if r.Method == "GET" {
			gets.Add(1)
			_, _ = io.WriteString(w, data)
		}
	}))
	defer src.Close()
	pair := src.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Proxy
	c.Gossip = &gossip.Config{Bind: "127.0.0.1:0", SecretFile: write("gossip", []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))))}
	p.Storage = filepath.Join(root, "data")
	p.CertFile = write("cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	p.KeyFile = write("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	c.Node.ID = "example.com"
	c.Peer = &peer.Config{Listen: "127.0.0.1:0", CertFile: p.CertFile, KeyFile: p.KeyFile, CAFile: p.CertFile}
	hash, err := bcrypt.GenerateFromPassword([]byte("local"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	p.UsersFile = write("users", append([]byte("alice:"), hash...))
	p.ACLFile = write("acl", []byte("users: {alice: {pull: ['corp/team/*']}}"))
	u := config.Registry{Endpoint: src.URL, CAFile: p.CertFile, CredentialsFile: write("secret", []byte(`{"username":"robot","password":"upstream"}`))}
	p.Registries = map[string]config.Registry{"corp": u}
	for _, bad := range []config.Registry{{CAFile: p.UsersFile}, {CAFile: "missing"}, {CredentialsFile: "missing"}} {
		if _, err := sources(map[string]config.Registry{"corp": bad}); err == nil {
			t.Fatal("invalid credentials or CA")
		}
	}
	// A conflict on the optional listener must fail startup and release the
	// explicit and admin listeners as well as the cache index.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()
	c.Admin.Listen = address(t)
	p.Listen = address(t)
	p.DockerMirror = &config.DockerMirror{Listen: occupied.Addr().String(), Repositories: []string{"library/alpine"}}
	startup, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if err := Run(startup, c, slog.Default()); err == nil {
		t.Fatal("proxy started with an occupied mirror listener")
	}
	for _, addr := range []string{c.Admin.Listen, p.Listen} {
		reopened, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal("listener leaked", addr, err)
		}
		if err = reopened.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for run := range 2 {
		c.Admin.Listen = address(t)
		p.Listen = address(t)
		if run == 0 {
			p.DockerMirror.Listen = address(t)
		} else {
			p.DockerMirror = nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		done := make(chan error, 1)
		go func() { done <- Run(ctx, c, slog.Default()) }()
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Listen+"/v2/corp/team/app/blobs/"+d.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("alice", "local")
		client := src.Client()
		client.Timeout = 5 * time.Second
		var resp *http.Response
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			resp, err = client.Do(req)
			if err == nil {
				break
			}
			select {
			case e := <-done:
				t.Fatal(e)
			case <-time.After(25 * time.Millisecond):
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		if err != nil || strings.TrimSpace(string(b)) != data || resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode, string(b), err)
		}
		if err = resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if p.DockerMirror != nil {
			check, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+p.DockerMirror.Listen+"/v2/", nil)
			if err != nil {
				t.Fatal(err)
			}
			mirrored, err := client.Do(check)
			if err != nil {
				t.Fatal(err)
			}
			if err = mirrored.Body.Close(); err != nil || mirrored.StatusCode != http.StatusOK {
				t.Fatal(mirrored.StatusCode, err)
			}
		}
		client.CloseIdleConnections()
		cancel()
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	}
	if gets.Load() != 1 {
		t.Fatal("upstream downloads", gets.Load())
	}
}
