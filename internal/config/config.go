package config

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Node struct {
		ID string `yaml:"id"`
	} `yaml:"node"`
	Admin struct {
		Listen string `yaml:"listen"`
	} `yaml:"admin"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

func Load(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("read configuration: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return c, fmt.Errorf("expected one YAML document")
	}
	if c.Node.ID == "" || c.ShutdownTimeout <= 0 {
		return c, fmt.Errorf("node.id and positive shutdown_timeout required")
	}
	addr, err := netip.ParseAddrPort(c.Admin.Listen)
	if err != nil || addr.Port() == 0 {
		return c, fmt.Errorf("admin.listen requires IP and nonzero port")
	}
	return c, nil
}
