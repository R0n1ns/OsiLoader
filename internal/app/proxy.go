package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	api "osiServ/internal/api/registry"
	"osiServ/internal/auth"
	"osiServ/internal/config"
	"osiServ/internal/download"
	"osiServ/internal/gossip"
	"osiServ/internal/metrics"
	"osiServ/internal/peer"
	"osiServ/internal/registry"
	"osiServ/internal/storage/cas"
	"osiServ/internal/storage/metadata"
)

func sources(cfg map[string]config.Registry) (*registry.Client, error) {
	sources := make(map[string]registry.Upstream)
	for name, item := range cfg {
		u := registry.Upstream{Endpoint: item.Endpoint, TokenHosts: item.TokenHosts, BlobHosts: item.BlobHosts}
		if item.CredentialsFile != "" {
			cred, err := auth.LoadCredentials(item.CredentialsFile)
			if err != nil {
				return nil, err
			}
			u.Username, u.Password = cred.Username, cred.Password
		}
		if item.CAFile != "" {
			data, err := os.ReadFile(item.CAFile)
			if err != nil {
				return nil, err
			}
			u.Roots = x509.NewCertPool()
			if !u.Roots.AppendCertsFromPEM(data) {
				return nil, auth.ErrConfig
			}
		}
		sources[name] = u
	}
	return registry.New(sources)
}

func runProxy(ctx context.Context, admin net.Listener, c config.Config, log *slog.Logger, cluster *gossip.Cluster) (err error) {
	defer func() { _ = admin.Close() }()
	p := c.Proxy
	cfg, err := auth.ServerTLS(p.CertFile, p.KeyFile)
	if err != nil {
		return err
	}
	users, err := auth.Load(p.UsersFile, p.ACLFile)
	if err != nil {
		return err
	}
	client, err := sources(p.Registries)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	index, err := metadata.Open(p.Storage)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, index.Close()) }()
	endpoints := make(map[string]string)
	for alias, u := range p.Registries {
		endpoints[alias] = u.Endpoint
	}
	if err = index.ConfigureProofs(endpoints); err != nil {
		return err
	}
	var inventory cas.Index = index
	if cluster != nil {
		inventory = cluster.Advertise(index)
	}
	store, err := cas.OpenWithQuota(p.Storage, inventory, p.QuotaBytes)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.FlushAccess(index)) }()
	ln, err := tls.Listen("tcp", p.Listen, cfg)
	if err != nil {
		return err
	}
	downloads := download.NewWithLimits(p.MaxConcurrent, p.MaxQueued, p.MaxSubscribers)
	defer downloads.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	scrubbed := make(chan struct{})
	go func() {
		defer close(scrubbed)
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if e := store.Scrub(ctx); e != nil && ctx.Err() == nil {
					log.Error("cache verification failed", "error", e)
				}
			}
		}
	}()
	defer func() { cancel(); <-scrubbed }()
	m := metrics.New()
	m.Gauge("cache_bytes", "Published layer bytes.", func() float64 { used, _, _ := store.Stats(); return float64(used) })
	m.Counter("evictions_total", "Layers evicted under quota pressure.", func() float64 { _, n, _ := store.Stats(); return float64(n) })
	m.Counter("scrub_errors_total", "Corrupt layers detected by scheduled scans.", func() float64 { _, _, n := store.Stats(); return float64(n) })
	m.Gauge("active_downloads", "Occupied transfer slots.", func() float64 { return float64(downloads.Active()) })
	m.Gauge("queued_downloads", "Unique downloads waiting for a slot.", func() float64 { return float64(downloads.Queued()) })
	m.Gauge("waiting_requests", "Queued and coalesced requests.", func() float64 { return float64(downloads.Waiting()) })
	m.Gauge("members", "Nodes including self.", func() float64 {
		if cluster == nil {
			return 1
		}
		return float64(len(cluster.Members()))
	})
	if cluster != nil {
		m.Counter("events_total", "Accepted gossip announcements.", func() float64 { return float64(cluster.Index().Events()) })
	}
	handler := api.Handler{Metrics: m, Proofs: index, Access: users, Source: client, Store: store, Downloads: downloads}
	if c.Peer != nil {
		node, e := peer.New(c.Node.ID, *c.Peer, cluster, store)
		if e != nil {
			_ = ln.Close()
			return e
		}
		node.Metrics = m
		node.RegisterInventoryMetrics()
		handler.Peers = node
		served := make(chan error, 1)
		synced := make(chan struct{})
		go func() { served <- node.Serve(); cancel() }()
		go func() { defer close(synced); node.Sync(ctx, 30*time.Second) }()
		defer func() {
			cancel()
			<-synced
			stop, release := context.WithTimeout(context.Background(), c.ShutdownTimeout)
			defer release()
			err = errors.Join(err, node.Shutdown(stop), <-served)
		}()
	}
	srv := &http.Server{Handler: m.Wrap(log.With("node", c.Node.ID), handler),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		cancel()
		done <- err
	}()
	log.Info("registry listening", "address", ln.Addr().String())
	adminErr := serve(ctx, admin, c.ShutdownTimeout, log.With("node", c.Node.ID), m.Handler())
	shutdown, stop := context.WithTimeout(context.Background(), c.ShutdownTimeout)
	defer stop()
	err = srv.Shutdown(shutdown)
	if err != nil {
		err = errors.Join(err, srv.Close())
	}
	if result := <-done; !errors.Is(result, http.ErrServerClosed) {
		err = errors.Join(err, result)
	}
	return errors.Join(err, adminErr)
}
