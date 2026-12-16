package main

import (
	"context"
	"errors"
	"github.com/opencontainers/go-digest"
	"testing"
)

func TestBatch(t *testing.T) {
	d := digest.FromString("manifest").String()
	for _, failure := range []string{"", "pull", "digest", "inspect"} {
		run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == failure {
				return nil, errors.New("failed")
			}
			if failure == "inspect" {
				return nil, nil
			}
			if failure == "digest" {
				return []byte("[]"), nil
			}
			return []byte(`["app@` + d + `"]`), nil
		}
		rows, e := batch(t.Context(), run, "docker", "127.0.0.1:5000/app:v1", d, 25)
		if e != nil || len(rows) != 25 {
			t.Fatal(e)
		}
		for _, r := range rows {
			if r.Error != failure || failure == "" && r.Digest != d {
				t.Fatal(r)
			}
		}
	}
	if _, e := batch(t.Context(), nil, "podman", "127.0.0.1:5000/app:v1", d, 26); e == nil {
		t.Fatal("unbounded")
	}
}
