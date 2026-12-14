package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"osiServ/internal/config"
	"osiServ/internal/gossip"
)

func Run(ctx context.Context, c config.Config, log *slog.Logger) (result error) {
	ln, err := net.Listen("tcp", c.Admin.Listen)
	if err != nil {
		return err
	}
	var cluster *gossip.Cluster
	if c.Gossip != nil {
		cluster, err = gossip.Start(ctx, c.Node.ID, *c.Gossip, log)
		if err != nil {
			_ = ln.Close()
			return err
		}
		defer func() { result = errors.Join(result, cluster.Close()) }()
	}
	if c.Proxy != nil {
		return runProxy(ctx, ln, c, log, cluster)
	}
	return serve(ctx, ln, c.ShutdownTimeout, log.With("node", c.Node.ID), nil)
}

func serve(ctx context.Context, ln net.Listener, timeout time.Duration, log *slog.Logger, metrics http.Handler) error {
	var ready atomic.Bool
	mux := http.NewServeMux()
	if metrics != nil {
		mux.Handle("GET /metrics", metrics)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	done := make(chan error, 1)
	ready.Store(true)
	go func() { done <- srv.Serve(ln) }()
	log.Info("admin listening", "address", ln.Addr().String())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	ready.Store(false)
	shutdown, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := srv.Shutdown(shutdown)
	if err != nil {
		err = errors.Join(err, srv.Close())
	}
	if result := <-done; !errors.Is(result, http.ErrServerClosed) {
		return errors.Join(err, result)
	}
	log.Info("admin stopped")
	return err
}
