package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	c, err := Load("../../configs/config.example.yaml")
	if err != nil || c.ShutdownTimeout != 10*time.Second || c.Node.ID != "node-01" {
		t.Fatal(c, err)
	}
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if _, err := Load(path); err == nil {
		t.Fatal("missing file accepted")
	}
	for _, input := range []string{"unknown: true", "---\n{}\n---\n{}", "node: {id: test}", "node: {id: test}\nshutdown_timeout: 2s\nadmin: {listen: '127.0.0.1:0'}"} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestProxyLimit(t *testing.T) {
	c, err := Load("../../configs/proxy.example.yaml")
	if err != nil || c.Proxy == nil || c.Proxy.MaxConcurrent != 8 {
		t.Fatal(err)
	}
	for _, input := range []string{"max_concurrent: -1", "max_concurrent: 1"} {
		path := filepath.Join(t.TempDir(), "proxy.yaml")
		if err := os.WriteFile(path, []byte("node: {id: test}\nadmin: {listen: '127.0.0.1:9090'}\nshutdown_timeout: 2s\nproxy: {"+input+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}
