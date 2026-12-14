package gossip

import (
	"bytes"
	"encoding/base64"
	"github.com/opencontainers/go-digest"
	"log/slog"
	"os"
	"osiServ/internal/storage/cas"
	"osiServ/internal/storage/metadata"
	"path/filepath"
	"testing"
	"time"
)

func key(t *testing.T, b byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func await(t *testing.T, count int, nodes ...*Cluster) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		all := true
		for _, n := range nodes {
			if len(n.Members()) != count {
				all = false
			}
		}
		if all {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, n := range nodes {
		t.Log(n.Members())
	}
	t.Fatalf("membership did not reach %d", count)
}

func TestMembership(t *testing.T) {
	secret := key(t, 1)
	create := func(name, secret string, seeds ...string) *Cluster {
		cfg, err := settings(name, Config{Bind: "127.0.0.1:0", SecretFile: secret})
		if err != nil {
			t.Fatal(err)
		}
		cfg.ProbeInterval = 300 * time.Millisecond
		cfg.ProbeTimeout = 120 * time.Millisecond
		cfg.SuspicionMult = 3
		cfg.GossipInterval = 80 * time.Millisecond
		cfg.DeadNodeReclaimTime = 300 * time.Millisecond
		c, err := start(t.Context(), cfg, seeds, 500*time.Millisecond, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		})
		return c
	}
	a := create("a", secret)
	seed := a.Members()["a"]
	b := create("b", secret, seed)
	c := create("c", secret, seed)
	await(t, 3, a, b, c)
	db, err := metadata.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	idx := a.Advertise(db)
	if err := idx.Reconcile(map[digest.Digest]int64{}); err != nil {
		t.Fatal(err)
	}
	blob := digest.FromString("layer")
	wait := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			if len(b.Index().Owners(blob)) == want && len(c.Index().Owners(blob)) == want {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("availability did not converge", want)
	}
	if err := idx.Record(blob, 5); err != nil {
		t.Fatal(err)
	}
	wait(1)
	if a.Snapshot().Blobs[blob] != 5 {
		t.Fatal("missing local size")
	}
	if err := idx.Forget(blob); err != nil {
		t.Fatal(err)
	}
	wait(0)
	store, e := cas.OpenWithQuota(t.TempDir(), idx, 10)
	if e != nil {
		t.Fatal(e)
	}
	for _, data := range []string{"layer", "other", "layer"} {
		if err := store.Put(t.Context(), digest.FromString(data), 5, bytes.NewBufferString(data)); err != nil {
			t.Fatal(err)
		}
		if data == "layer" {
			wait(1)
		} else {
			wait(0)
		}
	}
	d := create("d", secret, seed)
	await(t, 4, a, b, c, d)
	foreign := create("foreign", key(t, 2))
	if n, err := foreign.list.Join([]string{seed}); err == nil || n != 0 {
		t.Fatal("mismatched key accepted")
	}
	await(t, 1, foreign)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	await(t, 3, a, b, c)
	start := time.Now()
	if err := c.stop(false); err != nil {
		t.Fatal(err)
	}
	await(t, 2, a, b)
	t.Log("detected unannounced exit after", time.Since(start))
	recovered := create("c", secret, seed)
	await(t, 3, a, b, recovered)
	for _, node := range []*Cluster{a, b} {
		if node.Members()["c"] != recovered.Members()["c"] {
			t.Fatal("stale address after restart")
		}
	}
}

func TestSettings(t *testing.T) {
	p := key(t, 1)
	good := Config{Bind: "127.0.0.1:0", SecretFile: p}
	bad := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(bad, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{{}, {Bind: good.Bind}, {Bind: good.Bind, SecretFile: bad}, {Bind: good.Bind, SecretFile: p, Advertise: "0.0.0.0:1"}} {
		if _, err := Start(t.Context(), "a", c, slog.Default()); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
	a, err := Start(t.Context(), "a", good, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	}()
	good.Advertise = a.Members()["a"]
	good.Bind = good.Advertise
	if _, err := Start(t.Context(), "duplicate", good, slog.Default()); err == nil {
		t.Fatal("accepted busy port")
	}
}
