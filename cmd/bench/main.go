// Command bench measures full CLI pulls against a prepared local test registry.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/domain"
)

type result struct {
	Seconds float64 `json:"seconds"`
	Error   string  `json:"error"`
	Digest  string  `json:"digest"`
}
type runner func(context.Context, string, ...string) ([]byte, error)

func measure(ctx context.Context, run runner, engine, name, expected string) result {
	start := time.Now()
	_, err := run(ctx, engine, "pull", name)
	r := result{Seconds: time.Since(start).Seconds()}
	if err != nil {
		r.Error = "pull"
		if ctx.Err() != nil {
			r.Error = "timeout"
		}
		return r
	}
	raw, err := run(ctx, engine, "image", "inspect", "--format", "{{json .RepoDigests}}", name)
	var refs []string
	if err != nil || json.Unmarshal(raw, &refs) != nil {
		r.Error = "inspect"
		return r
	}
	for _, ref := range refs {
		if strings.HasSuffix(ref, "@"+expected) {
			r.Digest = expected
			return r
		}
	}
	r.Error = "digest"
	return r
}
func batch(ctx context.Context, run runner, engine, name, expected string, n int) ([]result, error) {
	if _, err := domain.ParseDigest(expected); err != nil || digest.Digest(expected).Algorithm() != digest.SHA256 ||
		(engine != "docker" && engine != "podman") || !strings.HasPrefix(name, "127.0.0.1:") || n < 1 || n > 25 {
		return nil, fmt.Errorf("invalid benchmark arguments")
	}
	rows := make([]result, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range rows {
		wg.Go(func() { <-start; rows[i] = measure(ctx, run, engine, name, expected) })
	}
	close(start)
	wg.Wait()
	return rows, nil
}
func main() {
	engine := flag.String("engine", "", "docker or podman")
	name := flag.String("image", "", "local image with tag")
	expected := flag.String("digest", "", "expected manifest digest")
	count := flag.Int("parallel", 1, "concurrent pulls")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	run := func(ctx context.Context, engine string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, engine, args...)
		if args[0] == "pull" {
			return nil, cmd.Run()
		}
		return cmd.Output()
	}
	rows, err := batch(ctx, run, *engine, *name, *expected, *count)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(rows)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
