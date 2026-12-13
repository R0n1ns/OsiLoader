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
