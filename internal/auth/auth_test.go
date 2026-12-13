package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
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
	"golang.org/x/crypto/bcrypt"
	"osiServ/internal/domain"
)

func file(t *testing.T, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUsers(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users := "dev:" + string(hash)
	acl := "users: {dev: {pull: ['corp/team/*','hub/library/app']}}"
	userPath := file(t, []byte(users))
	a, err := Load(userPath, file(t, []byte(acl)))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, pass string
		valid      bool
	}{{"dev", "correct", true}, {"dev", "bad", false}, {"other", "correct", false}, {"dev", "", false}, {"dev", strings.Repeat("x", 73), false}} {
		req := httptest.NewRequest("GET", "https://localhost/v2/", nil)
		req.SetBasicAuth(test.name, test.pass)
		if user, ok := a.Authenticate(req); ok != test.valid || ok && user != test.name {
			t.Error("wrong login result")
		}
		req.TLS = nil
		if _, ok := a.Authenticate(req); ok {
			t.Error("plaintext accepted")
		}
	}
	for raw, want := range map[string]bool{"corp/team/app": true, "corp/team/sub/app": true, "corp/teams/app": false, "corp/team": false, "hub/team/app": false, "hub/library/app": true, "hub/library/app/child": false} {
		r, err := domain.ParseReference(raw)
		if err != nil || a.Allowed("dev", r.Repository) != want || a.Allowed("guest", r.Repository) {
			t.Error(raw)
		}
	}
	if a.Allowed("dev", domain.Repository{Alias: "corp", Path: "team/../other"}) {
		t.Fatal("traversal")
	}
	for _, bad := range []string{"", "dev:secret", users + "\n" + users, "dev:" + strings.Repeat("a", 60)} {
		if _, err := parse([]byte(bad), []byte(acl)); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("bad hash or secret disclosure")
		}
	}
	for _, bad := range []string{"{}", "users: {other: {}}", "users: {dev: {pull: ['corp/a*']}}", acl + "\n---\n{}"} {
		if _, err := parse([]byte(users), []byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := Load("", ""); err == nil {
		t.Fatal("users missing")
	}
	if _, err := Load(userPath, ""); err == nil {
		t.Fatal("acl missing")
	}
}

type headFunc func(context.Context, domain.Repository, digest.Digest, bool) (*http.Response, error)

func (f headFunc) Blob(ctx context.Context, r domain.Repository, d digest.Digest, head bool) (*http.Response, error) {
	return f(ctx, r, d, head)
}

func TestBinding(t *testing.T) {
	a := Access{rules: map[string]policy{"dev": {Pull: []string{"corp/team/*", "hub/team/*"}}}}
	d := digest.FromString("layer")
	calls := 0
	src := headFunc(func(_ context.Context, r domain.Repository, got digest.Digest, head bool) (*http.Response, error) {
		calls++
		if !head || got != d {
			t.Fatal("expected scoped HEAD")
		}
		if r.Alias == "hub" {
			return nil, os.ErrNotExist
		}
		h := http.Header{}
		h.Set("Docker-Content-Digest", d.String())
		if r.Path == "team/wrong" {
			h.Set("Docker-Content-Digest", digest.FromString("other").String())
		}
		return &http.Response{StatusCode: 200, ContentLength: 5, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	for raw, want := range map[string]error{"corp/team/app": nil, "hub/team/app": os.ErrNotExist, "corp/team/wrong": ErrDenied, "corp/other/app": ErrDenied} {
		r, err := domain.ParseReference(raw)
		if err != nil {
			t.Fatal(err)
		}
		n, err := a.CheckBlob(t.Context(), "dev", r.Repository, d, src)
		if !errors.Is(err, want) || err == nil && n != 5 {
			t.Fatal(raw, n, err)
		}
	}
	if calls != 3 {
		t.Fatal("unauthorized upstream access")
	}
	if _, err := a.CheckBlob(t.Context(), "dev", domain.Repository{Alias: "corp", Path: "team/app"}, "bad", src); err == nil {
		t.Fatal("invalid digest")
	}
}

func TestServiceCredentials(t *testing.T) {
	c, err := LoadCredentials(file(t, []byte(`{"username":"dev","password":"test"}`)))
	if err != nil || c.Username != "dev" || c.Password != "test" {
		t.Fatal("credentials")
	}
	if _, err := LoadCredentials(""); err == nil {
		t.Fatal("missing file")
	}
	if _, err := LoadCredentials(file(t, []byte(`{"password":"secret"}`))); !errors.Is(err, ErrConfig) {
		t.Fatal("invalid credentials")
	}
}

func TestServerTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	priv := file(t, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if _, err = ServerTLS("", priv); err == nil {
		t.Fatal("no certificate")
	}
	for _, expiry := range []time.Duration{-time.Hour, time.Hour} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(expiry)}
		cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := ServerTLS(file(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), priv)
		if expiry < 0 {
			if err == nil {
				t.Fatal("expired cert")
			}
			continue
		}
		if err != nil || cfg.MinVersion < tls.VersionTLS12 {
			t.Fatal(err)
		}
		leaf := cfg.Certificates[0].Leaf
		roots := x509.NewCertPool()
		opts := x509.VerifyOptions{Roots: roots, DNSName: "localhost"}
		if _, err := leaf.Verify(opts); err == nil {
			t.Fatal("untrusted CA")
		}
		roots.AddCert(leaf)
		if _, err := leaf.Verify(opts); err != nil {
			t.Fatal(err)
		}
	}
}
