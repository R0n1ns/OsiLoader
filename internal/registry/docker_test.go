//go:build integration

package registry

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/domain"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		t.Fatal(args, err)
	}
	return strings.TrimSpace(string(out))
}

// The temporary registry only binds loopback. A TLS frontend challenges the
// client so the same test exercises both anonymous and private endpoints.
func TestDockerRegistry(t *testing.T) {
	id := docker(t, "run", "--rm", "-d", "-p", "127.0.0.1::5000", "-e", "REGISTRY_HTTP_RELATIVEURLS=true", "registry:2")
	defer docker(t, "stop", id)
	base := "http://" + docker(t, "port", id, "5000/tcp")
	target, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Timeout: 5 * time.Second}
	for i := 0; i < 30; i++ {
		resp, err := hc.Get(base + "/v2/")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	send := func(method, path, data, kind string, want int) string {
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", kind)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != want {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %d: %s", path, resp.StatusCode, b)
		}
		return resp.Header.Get("Location")
	}
	config := "{}"
	d := digest.FromString(config)
	loc := send("POST", "/v2/team/app/blobs/uploads/", "", "application/octet-stream", 202)
	send("PUT", loc+"&digest="+d.String(), config, "application/octet-stream", 201)
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":2,"digest":"%s"},"layers":[]}`, domain.DockerManifest, d)
	send("PUT", "/v2/team/app/manifests/latest", manifest, domain.DockerManifest, 201)
	proxy := httputil.NewSingleHostReverseProxy(target)
	public := httptest.NewTLSServer(proxy)
	defer public.Close()
	private := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); user != "reader" || pass != "test" {
			w.Header().Set("WWW-Authenticate", `Basic realm="corp"`)
			w.WriteHeader(401)
			return
		}
		r.Header.Del("Authorization")
		proxy.ServeHTTP(w, r)
	}))
	defer private.Close()
	c, err := New(map[string]Upstream{"corp": upstream(private), "hub": {Endpoint: public.URL, Roots: upstream(public).Roots}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	for _, alias := range []string{"corp", "hub"} {
		ref := ref("team/app")
		ref.Alias = alias
		r, err := c.Manifest(t.Context(), ref, domain.DockerManifest, false)
		if body(t, r, err) != manifest {
			t.Fatal("manifest mismatch")
		}
		ref.Digest = digest.FromString(manifest)
		r, err = c.Manifest(t.Context(), ref, domain.DockerManifest, true)
		if body(t, r, err) != "" || r.ContentLength != int64(len(manifest)) {
			t.Fatal("manifest HEAD mismatch")
		}
		r, err = c.Blob(t.Context(), ref.Repository, d, true)
		if body(t, r, err) != "" || r.ContentLength != 2 {
			t.Fatal("blob HEAD mismatch")
		}
		r, err = c.Blob(t.Context(), ref.Repository, d, false)
		if body(t, r, err) != config {
			t.Fatal("blob mismatch")
		}
	}
}
