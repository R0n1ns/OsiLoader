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

func TestDockerMirrorConfig(t *testing.T) {
	base, err := os.ReadFile("../../configs/proxy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, block string
		ok          bool
	}{
		{"valid", "{listen: '127.0.0.1:5001', repositories: [library/busybox]}", true},
		{"private", "{listen: '127.0.0.1:5001', repositories: [team/app]}", false},
		{"nested", "{listen: '127.0.0.1:5001', repositories: [library/team/app]}", false},
		{"tag", "{listen: '127.0.0.1:5001', repositories: ['library/busybox:latest']}", false},
		{"wildcard", "{listen: '127.0.0.1:5001', repositories: ['library/*']}", false},
		{"empty", "{listen: '127.0.0.1:5001', repositories: []}", false},
		{"same proxy", "{listen: '127.0.0.1:5000', repositories: [library/busybox]}", false},
		{"same admin", "{listen: '127.0.0.1:9090', repositories: [library/busybox]}", false},
		{"credentials", "{listen: '127.0.0.1:5001', repositories: [library/busybox], credentials_file: private.json}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "proxy.yaml")
			if err := os.WriteFile(path, append(base[:len(base):len(base)], []byte("\n  docker_mirror: "+tc.block+"\n")...), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(path)
			if (err == nil) != tc.ok || tc.ok && c.Proxy.DockerMirror.Listen != "127.0.0.1:5001" {
				t.Fatal(c, err)
			}
		})
	}
}
