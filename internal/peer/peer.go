// Package peer transfers verified local blobs between mutually authenticated nodes.
package peer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/auth"
	"osiServ/internal/discovery"
	"osiServ/internal/metrics"
	"osiServ/internal/storage/cas"
)

type Config struct {
	Listen   string            `yaml:"listen"`
	CertFile string            `yaml:"cert_file"`
	KeyFile  string            `yaml:"key_file"`
	CAFile   string            `yaml:"ca_file"`
	Nodes    map[string]string `yaml:"nodes"`
}

type Cluster interface {
	Members() map[string]string
	Snapshot() discovery.Snapshot
	Index() *discovery.Index
}

type Node struct {
	Metrics                   *metrics.Metrics
	selector                  selector
	cluster                   Cluster
	store                     *cas.Store
	clients                   map[string]*http.Client
	addresses                 map[string]string
	server                    *http.Server
	listener                  net.Listener
	pages                     pages
	syncConflicts, syncErrors atomic.Uint64
}

func New(id string, c Config, cluster Cluster, store *cas.Store) (*Node, error) {
	if cluster == nil || store == nil || c.Listen == "" {
		return nil, errors.New("peer requires gossip, storage and listen address")
	}
	cfg, err := auth.ServerTLS(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, auth.ErrConfig
	}
	leaf := cfg.Certificates[0].Leaf
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: id}); err != nil {
		return nil, err
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.MinVersion = tls.VersionTLS13
	n := &Node{cluster: cluster, store: store, clients: make(map[string]*http.Client), addresses: make(map[string]string)}
	n.selector.peers = make(map[string]*stats)
	for name, addr := range c.Nodes {
		n.selector.peers[name] = &stats{}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" || name == "" || name == id {
			return nil, errors.New("invalid peer address")
		}
		t := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, Certificates: cfg.Certificates, MinVersion: tls.VersionTLS13},
			ForceAttemptHTTP2: true, DisableCompression: true, MaxConnsPerHost: 3, IdleConnTimeout: 90 * time.Second,
			DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
		n.clients[name] = &http.Client{Transport: t, Timeout: 30 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		n.addresses[name] = addr
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/blobs/{digest}", n.serveBlob)
	mux.HandleFunc("GET /internal/v1/inventory", n.serveInventory)
	mux.HandleFunc("GET /internal/v1/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	n.server = &http.Server{TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || !n.allowed(r.TLS) {
			w.WriteHeader(403)
			return
		}
		mux.ServeHTTP(w, r)
	})}
	n.listener, err = net.Listen("tcp", c.Listen)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (n *Node) allowed(state *tls.ConnectionState) bool {
	if state == nil || len(state.VerifiedChains) == 0 {
		return false
	}
	for _, name := range state.PeerCertificates[0].DNSNames {
		if _, ok := n.clients[name]; ok {
			return true
		}
	}
	return false
}

func (n *Node) Serve() error {
	err := n.server.ServeTLS(n.listener, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (n *Node) Shutdown(ctx context.Context) error {
	for _, c := range n.clients {
		c.CloseIdleConnections()
	}
	if err := n.server.Shutdown(ctx); err != nil {
		return errors.Join(err, n.server.Close())
	}
	return nil
}

func (n *Node) serveBlob(w http.ResponseWriter, r *http.Request) {
	d, err := digest.Parse(r.PathValue("digest"))
	if err != nil || d.Algorithm() != digest.SHA256 {
		w.WriteHeader(400)
		return
	}
	f, err := n.store.Read(d)
	if errors.Is(err, os.ErrNotExist) {
		w.WriteHeader(404)
		return
	}
	if err != nil {
		w.WriteHeader(500)
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", d.String())
	n.Metrics.Send(w, r, f, true)
}

var ErrMissing = errors.New("peer does not have blob")

func (n *Node) get(ctx context.Context, id, path string) (*http.Response, error) {
	c := n.clients[id]
	if c == nil {
		return nil, errors.New("unknown peer")
	}
	u := "https://" + n.addresses[id] + "/internal/v1/" + path
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusConflict {
			return nil, errInventoryConflict
		}
		if resp.StatusCode == 404 {
			return nil, ErrMissing
		}
		return nil, fmt.Errorf("peer HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// Fetch uses the same atomic SHA-256 verification as registry downloads.
func (n *Node) Fetch(ctx context.Context, id string, d digest.Digest, size int64) error {
	return n.fetchObserved(ctx, id, d, size, nil)
}

func (n *Node) fetchObserved(ctx context.Context, id string, d digest.Digest, size int64, read *time.Duration) error {
	return n.Metrics.Attempt(metrics.Peer, cas.ErrIntegrity, func(wrap func(io.Reader) io.Reader) error {
		return n.fetch(ctx, id, d, size, wrap, read)
	})
}

func (n *Node) fetch(ctx context.Context, id string, d digest.Digest, size int64, wrap func(io.Reader) io.Reader, read *time.Duration) error {
	if d.Validate() != nil || d.Algorithm() != digest.SHA256 {
		return cas.ErrIntegrity
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	resp, err := n.get(ctx, id, "blobs/"+d.String())
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ContentLength != size || resp.Header.Get("Docker-Content-Digest") != d.String() {
		return cas.ErrIntegrity
	}
	timer := time.AfterFunc(15*time.Second, cancel)
	defer timer.Stop()
	return n.store.Put(ctx, d, size, progressReader{wrap(resp.Body), timer, read})
}

type progressReader struct {
	body  io.Reader
	timer *time.Timer
	read  *time.Duration
}

func (r progressReader) Read(p []byte) (int, error) {
	var start time.Time
	if r.read != nil {
		start = time.Now()
	}
	n, err := r.body.Read(p)
	if r.read != nil {
		*r.read += time.Since(start)
	}
	if n > 0 {
		r.timer.Reset(15 * time.Second)
	}
	return n, err
}

func (n *Node) Inventory(ctx context.Context, id string) (discovery.Snapshot, error) {
	var s discovery.Snapshot
	for offset := 0; ; {
		query := url.Values{"offset": {strconv.Itoa(offset)}, "session": {s.Session}, "seq": {strconv.FormatUint(s.Sequence, 10)}}
		resp, err := n.get(ctx, id, "inventory?"+query.Encode())
		if err != nil {
			return s, err
		}
		var page page
		err = json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&page)
		_ = resp.Body.Close()
		if err != nil {
			return s, err
		}
		if offset == 0 {
			s = discovery.Snapshot{Node: id, Session: page.Session, Sequence: page.Sequence, Blobs: make(map[digest.Digest]int64)}
		}
		if offset > 0 && (page.Session != s.Session || page.Sequence != s.Sequence) {
			return s, errInventoryConflict
		}
		if page.Node != id || len(page.Items) > pageSize {
			return s, errors.New("inconsistent inventory")
		}
		for _, item := range page.Items {
			s.Blobs[item.Digest] = item.Size
		}
		offset += len(page.Items)
		if !page.More {
			return s, nil
		}
		if len(page.Items) == 0 || offset >= 1000000 {
			return s, errors.New("invalid inventory pagination")
		}
	}
}
