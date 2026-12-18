package registry

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/domain"
)

func testClient(t testing.TB, u Upstream) *Client {
	t.Helper()
	c, err := New(map[string]Upstream{"corp": u})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func upstream(s *httptest.Server) Upstream {
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return Upstream{Endpoint: s.URL, Roots: pool, Username: "reader", Password: "test"}
}

func ref(path string) domain.Reference {
	return domain.Reference{Repository: domain.Repository{Alias: "corp", Path: path}, Tag: "latest"}
}

func body(t testing.TB, r *http.Response, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	b, e := io.ReadAll(r.Body)
	if e = errors.Join(e, r.Body.Close()); e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestBearer(t *testing.T) {
	var issued, valid atomic.Int32
	var s *httptest.Server
	s = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			user, pass, _ := r.BasicAuth()
			scope := r.URL.Query().Get("scope")
			if user != "reader" || pass != "test" || r.URL.Query().Get("service") != "local" || !strings.HasSuffix(scope, ":pull") {
				t.Error("wrong token request")
			}
			issued.Add(1)
			_, _ = fmt.Fprintf(w, `{"token":"%s-%d"}`, scope, valid.Load())
			return
		}
		name := strings.Split(r.URL.Path, "/")[2]
		scope := "repository:" + name + ":pull"
		if r.Header.Get("Authorization") != fmt.Sprintf("Bearer %s-%d", scope, valid.Load()) {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="local",scope="%s"`, s.URL, scope))
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Error("missing accept")
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer s.Close()
	c := testClient(t, upstream(s))
	for i, name := range []string{"a", "a", "b", "a"} {
		if i == 3 {
			valid.Add(1)
		}
		r, e := c.Manifest(t.Context(), ref(name), "application/json", false)
		if body(t, r, e) != "ok" {
			t.Fatal("missing response")
		}
	}
	if issued.Load() != 3 {
		t.Fatal(issued.Load())
	}
}

func TestRedirect(t *testing.T) {
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Referer() != "" {
			t.Error("leaked credential")
		}
		_, _ = fmt.Fprint(w, "layer")
	}))
	defer dest.Close()
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "reader" || p != "test" {
			w.Header().Set("WWW-Authenticate", `Basic realm="local"`)
			w.WriteHeader(401)
			return
		}
		http.Redirect(w, r, dest.URL+"/file?sig=private", http.StatusTemporaryRedirect)
	}))
	defer src.Close()
	u := upstream(src)
	u.Roots.AddCert(dest.Certificate())
	d := digest.FromString("layer")
	if _, err := testClient(t, u).Blob(t.Context(), ref("app").Repository, d, false); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
	u.BlobHosts = []string{dest.Listener.Addr().String()}
	r, e := testClient(t, u).Blob(t.Context(), ref("app").Repository, d, false)
	if body(t, r, e) != "layer" {
		t.Fatal("redirect failed")
	}
}

func TestUntrustedRealm(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("untrusted token service contacted")
	}))
	defer other.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="local"`, other.URL))
		w.WriteHeader(401)
	}))
	defer s.Close()
	u := upstream(s)
	u.Roots.AddCert(other.Certificate())
	u.BlobHosts = []string{other.Listener.Addr().String()}
	if _, err := testClient(t, u).Manifest(t.Context(), ref("app"), "", false); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
}

func TestFailures(t *testing.T) {
	for _, code := range []int{401, 403, 404, 429, 500, 503} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		_, err := testClient(t, upstream(s)).Manifest(t.Context(), ref("app"), "", true)
		s.Close()
		if !errors.Is(err, StatusError(code)) {
			t.Fatal(code, err)
		}
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "5")
		_, _ = fmt.Fprint(w, "x")
	}))
	defer s.Close()
	c := testClient(t, upstream(s))
	r, e := c.Manifest(t.Context(), ref("app"), "", false)
	if e != nil {
		t.Fatal(e)
	}
	_, e = io.ReadAll(r.Body)
	if err := r.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = c.Manifest(ctx, ref("app"), "", true); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e = New(map[string]Upstream{"corp": {Endpoint: "http://unsafe"}}); e == nil {
		t.Fatal("accepted http")
	}
	for _, bad := range []domain.Reference{ref("../bad"), {Repository: ref("a").Repository, Tag: "a/b"}, {Digest: "invalid"}} {
		if _, e = c.Manifest(t.Context(), bad, "", false); e == nil {
			t.Fatal(bad)
		}
	}
	if _, e = c.Blob(t.Context(), ref("a").Repository, "bad", false); e == nil {
		t.Fatal("bad digest")
	}
}

func TestTLSFailureAndOffline(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v2/app/manifests/"+digest.FromString("manifest").String() {
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, "manifest")
	}))
	defer s.Close()
	u := upstream(s)
	r := domain.Reference{Repository: ref("app").Repository, Digest: digest.FromString("manifest")}
	resp, err := testClient(t, u).Manifest(t.Context(), r, "", false)
	if body(t, resp, err) != "manifest" {
		t.Fatal("wrong manifest body")
	}

	untrusted := u
	untrusted.Roots = x509.NewCertPool()
	resp, err = testClient(t, untrusted).Manifest(t.Context(), r, "", false)
	if resp != nil {
		_ = resp.Body.Close()
		t.Fatal("untrusted certificate accepted")
	}
	if !errors.Is(err, ErrUpstream) || errors.Is(err, ErrOffline) {
		t.Fatalf("certificate failure classified as %v", err)
	}

	s.Close()
	resp, err = testClient(t, u).Manifest(t.Context(), r, "", false)
	if resp != nil {
		_ = resp.Body.Close()
		t.Fatal("stopped registry returned a manifest")
	}
	if !errors.Is(err, ErrOffline) {
		t.Fatalf("offline registry classified as %v", err)
	}
}

func BenchmarkReuse(b *testing.B) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer s.Close()
	for _, reuse := range []bool{false, true} {
		b.Run(fmt.Sprintf("pool=%t", reuse), func(b *testing.B) {
			c := testClient(b, upstream(s))
			var count atomic.Int64
			ctx := httptrace.WithClientTrace(b.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
				if !i.Reused {
					count.Add(1)
				}
			}})
			for b.Loop() {
				if !reuse {
					c.CloseIdleConnections()
				}
				r, e := c.Manifest(ctx, ref("app"), "", true)
				body(b, r, e)
			}
			b.ReportMetric(float64(count.Load()), "connections")
		})
	}
}
