package app

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"osiServ/internal/config"
)

func TestLifecycle(t *testing.T) {
	addr := "127.0.0.1:0"
	for range 2 {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		addr = ln.Addr().String()
		var c config.Config
		c.Admin.Listen = addr
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		if Run(ctx, c, slog.Default()) == nil {
			t.Fatal("busy port accepted")
		}
		done := make(chan error, 1)
		go func() { done <- serve(ctx, ln, time.Second, slog.Default(), nil) }()
		client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
		for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/": 404} {
			resp, err := client.Get("http://" + addr + path)
			if err != nil {
				t.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != want {
				t.Errorf("%s returned %d", path, resp.StatusCode)
			}
		}
		client.CloseIdleConnections()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("shutdown timed out")
		}
	}
}
