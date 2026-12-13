package peer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/discovery"
	"osiServ/internal/storage/cas"
	"osiServ/internal/storage/metadata"
)

type testCluster struct {
	index *discovery.Index
	snap  discovery.Snapshot
}

func (c *testCluster) Snapshot() discovery.Snapshot { return c.snap }
func (c *testCluster) Members() map[string]string   { return map[string]string{"a": "localhost"} }
func (c *testCluster) Index() *discovery.Index      { return c.index }

func certs(t testing.TB) func(string) Config {
	t.Helper()
	root := t.TempDir()
	save := func(name, typ string, der []byte) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	path := save("ca", "CERTIFICATE", der)
	seq := int64(1)
	return func(id string) Config {
		seq++
		k := key()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(seq), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{id}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		data, err := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		priv, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return Config{Listen: "127.0.0.1:0", CertFile: save(id, "CERTIFICATE", data), KeyFile: save(id+".key", "EC PRIVATE KEY", priv), CAFile: path}
	}
}

func newStore(t testing.TB) *cas.Store {
	root := t.TempDir()
	idx, err := metadata.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := idx.Close(); err != nil {
			t.Error(err)
		}
	})
	s, err := cas.Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startNode(t testing.TB, name string, c Config) *Node {
	t.Helper()
	cluster := &testCluster{discovery.New(), discovery.Snapshot{Node: name, Session: "session", Sequence: 5, Blobs: map[digest.Digest]int64{}}}
	n, err := New(name, c, cluster, newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- n.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := n.Shutdown(ctx); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return n
}

func pair(t testing.TB) (*Node, *Node) {
	makeCert := certs(t)
	ca, cb := makeCert("a"), makeCert("b")
	ca.Nodes = map[string]string{"b": "127.0.0.1:1"}
	a := startNode(t, "a", ca)
	cb.Nodes = map[string]string{"a": a.listener.Addr().String()}
	return a, startNode(t, "b", cb)
}

func TestTransfer(t *testing.T) {
	a, b := pair(t)
	ctx := t.Context()
	d := digest.FromString("abc")
	if err := b.Fetch(ctx, "a", d, 3); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	if err := a.store.Put(ctx, d, 3, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	if err := b.Fetch(ctx, "a", d, 2); !errors.Is(err, cas.ErrIntegrity) {
		t.Fatal(err)
	}
	if err := b.Fetch(ctx, "a", d, 3); err != nil {
		t.Fatal(err)
	}
	if err := b.store.Delete(d); err != nil {
		t.Fatal(err)
	}
	file, err := a.store.Read(d)
	if err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file.Name(), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = b.Fetch(ctx, "a", d, 3); !errors.Is(err, cas.ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err = b.store.Read(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("corrupt layer published")
	}
	if err = b.Fetch(ctx, "a", "bad", 3); err == nil {
		t.Fatal("invalid digest")
	}
	if err = b.Fetch(ctx, "other", d, 3); err == nil {
		t.Fatal("unknown peer")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err = b.Fetch(cancelCtx, "a", d, 3); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, path := range []string{"blobs/bad", "inventory?offset=-1", "inventory?offset=42"} {
		if _, err := b.get(ctx, "a", path); err == nil {
			t.Error(path)
		}
	}
	resp, err := b.get(ctx, "a", "health")
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInventory(t *testing.T) {
	a, b := pair(t)
	for k := range 1200 {
		a.cluster.Snapshot().Blobs[digest.FromString(fmt.Sprint(k))] = int64(k)
	}
	idx := b.cluster.Index()
	idx.Join("a", "session")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); b.Sync(ctx, 100*time.Millisecond) }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if len(idx.Owners(digest.FromString("1100"))) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	for d := range a.cluster.Snapshot().Blobs {
		if len(idx.Owners(d)) != 1 {
			t.Fatal("missing", d)
		}
	}
}

func TestIdentity(t *testing.T) {
	a, b := pair(t)
	for _, other := range []bool{false, true} {
		cfg := b.clients["a"].Transport.(*http.Transport).TLSClientConfig.Clone()
		cfg.Certificates = nil
		if other {
			bad := certs(t)("b")
			key, err := tls.LoadX509KeyPair(bad.CertFile, bad.KeyFile)
			if err != nil {
				t.Fatal(err)
			}
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &key, nil }
		}
		c := http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}, Timeout: 3 * time.Second}
		resp, err := c.Get("https://" + a.listener.Addr().String() + "/internal/v1/health")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("untrusted peer accepted")
		}
	}
	if a.allowed(nil) {
		t.Fatal("no TLS")
	}
	cfg := certs(t)("wrong")
	if _, err := New("b", cfg, b.cluster, b.store); err == nil {
		t.Fatal("wrong identity")
	}
	cfg.Nodes = map[string]string{"x": "bad"}
	if _, err := New("wrong", cfg, b.cluster, b.store); err == nil {
		t.Fatal("bad address")
	}
	cfg.CAFile = cfg.KeyFile
	if _, err := New("wrong", cfg, b.cluster, b.store); err == nil {
		t.Fatal("bad CA")
	}
	cfg.CAFile = "missing"
	if _, err := New("wrong", cfg, b.cluster, b.store); err == nil {
		t.Fatal("missing CA")
	}
	if _, err := New("wrong", Config{Listen: "bad"}, b.cluster, b.store); err == nil {
		t.Fatal("missing key")
	}
	if _, err := New("wrong", Config{}, nil, nil); err == nil {
		t.Fatal("missing configuration")
	}
}

func TestInterrupted(t *testing.T) {
	_, b := pair(t)
	d := digest.FromString("abc")
	stream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "3")
		w.Header().Set("Docker-Content-Digest", d.String())
		_, _ = io.WriteString(w, "a")
	}))
	stream.EnableHTTP2 = true
	stream.StartTLS()
	defer stream.Close()
	b.clients["a"] = stream.Client()
	b.addresses["a"] = stream.Listener.Addr().String()
	if err := b.Fetch(t.Context(), "a", d, 3); err == nil {
		t.Fatal("short stream accepted")
	}
	if _, err := b.store.Read(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestInvalidInventory(t *testing.T) {
	_, b := pair(t)
	for _, bad := range []string{"{", `{"Node":"other"}`, `{"Node":"a","More":true}`} {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, bad) }))
		s.EnableHTTP2 = true
		s.StartTLS()
		b.clients["a"] = s.Client()
		b.addresses["a"] = s.Listener.Addr().String()
		_, err := b.Inventory(t.Context(), "a")
		s.Close()
		if err == nil {
			t.Fatal("invalid inventory accepted")
		}
	}
	if _, err := b.Inventory(t.Context(), "unknown"); err == nil {
		t.Fatal("unknown peer")
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func BenchmarkTransfer(b *testing.B) {
	a, receiver := pair(b)
	const size = 512 << 20
	d, err := digest.FromReader(io.LimitReader(zeroReader{}, size))
	if err != nil {
		b.Fatal(err)
	}
	if err := a.store.Put(b.Context(), d, size, io.LimitReader(zeroReader{}, size)); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(size)
	for b.Loop() {
		if err := receiver.Fetch(b.Context(), "a", d, size); err != nil {
			b.Fatal(err)
		}
		if err := receiver.store.Delete(d); err != nil {
			b.Fatal(err)
		}
	}
}
