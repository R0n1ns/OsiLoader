// Package registry implements authenticated read-only OCI requests.
package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	"oras.land/oras-go/v2/registry/remote/auth"

	"osiServ/internal/domain"
)

type Upstream struct {
	Endpoint              string
	Username, Password    string
	Roots                 *x509.CertPool
	TokenHosts, BlobHosts []string
}

type Client struct{ sources map[string]source }
type source struct {
	base      string
	auth      *auth.Client
	transport *http.Transport
}

// Requests for tokens may carry service credentials. Signed blob redirects
// have a separate allowlist and must never receive registry credentials.
type guardedTransport struct {
	transport *http.Transport
	hosts     map[string]bool
}

func (g guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	credentials, ok := g.hosts[req.URL.Host]
	if !ok || req.URL.Scheme != "https" || req.URL.User != nil || (!credentials && req.Header.Get("Authorization") != "") {
		return nil, errors.New("untrusted upstream destination")
	}
	return g.transport.RoundTrip(req)
}

func redirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("redirect limit exceeded")
	}
	req.Header.Del("Referer")
	if req.URL.Host != via[0].URL.Host {
		req.Header.Del("Authorization")
	}
	return nil
}

func New(config map[string]Upstream) (*Client, error) {
	c := &Client{sources: make(map[string]source)}
	for alias, u := range config {
		base, err := url.Parse(strings.TrimSuffix(u.Endpoint, "/"))
		_, refErr := domain.ParseReference(alias + "/app")
		if err != nil || refErr != nil || strings.Contains(alias, "/") ||
			base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
			base.Path != "" || base.RawQuery != "" || base.Fragment != "" || base.ForceQuery ||
			(u.Username == "") != (u.Password == "") {
			return nil, fmt.Errorf("invalid upstream for %q", alias)
		}
		hosts := map[string]bool{}
		for _, host := range u.BlobHosts {
			hosts[host] = false
		}
		for _, host := range u.TokenHosts {
			hosts[host] = true
		}
		hosts[base.Host] = true
		tr := &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{RootCAs: u.Roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns: 64, MaxIdleConnsPerHost: 16, MaxConnsPerHost: 32,
			IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true, DisableCompression: true,
		}
		client := &auth.Client{
			Client:     &http.Client{Transport: guardedTransport{tr, hosts}, CheckRedirect: redirect, Timeout: 30 * time.Minute},
			Cache:      auth.NewCache(),
			Credential: auth.StaticCredential(base.Host, auth.Credential{Username: u.Username, Password: u.Password}),
		}
		c.sources[alias] = source{base.String(), client, tr}
	}
	return c, nil
}

func (c *Client) CloseIdleConnections() {
	for _, s := range c.sources {
		s.transport.CloseIdleConnections()
	}
}

type StatusError int

func (e StatusError) Error() string { return fmt.Sprintf("upstream HTTP %d", e) }

var ErrOffline = fmt.Errorf("%w: network unavailable", ErrUpstream)

var ErrUpstream = errors.New("upstream request failed")

// Manifest returns a live response. The caller must close the body.
func (c *Client) Manifest(ctx context.Context, r domain.Reference, accept string, head bool) (*http.Response, error) {
	ref := r.Tag
	if r.Digest != "" {
		if _, err := domain.ParseDigest(r.Digest.String()); err != nil {
			return nil, err
		}
		ref = r.Digest.String()
	} else if parsed, err := domain.ParseReference(r.Alias + "/" + r.Path + ":" + ref); err != nil || parsed.Tag != ref || parsed.Repository != r.Repository {
		return nil, domain.ErrReference
	}
	return c.request(ctx, r.Repository, "manifests/"+ref, accept, head)
}

func (c *Client) Blob(ctx context.Context, repo domain.Repository, d digest.Digest, head bool) (*http.Response, error) {
	if _, err := domain.ParseDigest(d.String()); err != nil {
		return nil, err
	}
	return c.request(ctx, repo, "blobs/"+d.String(), "", head)
}

func (c *Client) request(ctx context.Context, repo domain.Repository, path, accept string, head bool) (*http.Response, error) {
	s, ok := c.sources[repo.Alias]
	parsed, err := domain.ParseReference(repo.Alias + "/" + repo.Path)
	if !ok || err != nil || parsed.Repository != repo {
		return nil, domain.ErrReference
	}
	method := http.MethodGet
	if head {
		method = http.MethodHead
	}
	ctx = auth.WithScopes(ctx, auth.ScopeRepository(repo.Path, "pull"))
	req, err := http.NewRequestWithContext(ctx, method, s.base+"/v2/"+repo.Path+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := s.auth.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Transport errors can contain signed URLs. Never treat a policy
		// rejection or a certificate failure as a network outage.
		var op *net.OpError
		if errors.As(err, &op) || errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrOffline
		}
		return nil, ErrUpstream
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, StatusError(resp.StatusCode)
	}
	return resp, nil
}
