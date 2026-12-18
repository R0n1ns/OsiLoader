package config

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"osiServ/internal/domain"
	"osiServ/internal/gossip"
	"osiServ/internal/peer"
)

type Registry struct {
	Endpoint        string   `yaml:"endpoint"`
	CredentialsFile string   `yaml:"credentials_file"`
	CAFile          string   `yaml:"ca_file"`
	TokenHosts      []string `yaml:"token_hosts"`
	BlobHosts       []string `yaml:"blob_hosts"`
}

type Proxy struct {
	DockerMirror   *DockerMirror       `yaml:"docker_mirror"`
	QuotaBytes     int64               `yaml:"quota_bytes"`
	MaxQueued      int                 `yaml:"max_queued"`
	MaxSubscribers int                 `yaml:"max_subscribers"`
	MaxConcurrent  int                 `yaml:"max_concurrent"`
	Listen         string              `yaml:"listen"`
	CertFile       string              `yaml:"cert_file"`
	KeyFile        string              `yaml:"key_file"`
	UsersFile      string              `yaml:"users_file"`
	ACLFile        string              `yaml:"acl_file"`
	Storage        string              `yaml:"storage"`
	Registries     map[string]Registry `yaml:"registries"`
}

type DockerMirror struct {
	Listen       string   `yaml:"listen"`
	Repositories []string `yaml:"repositories"`
}

func (m DockerMirror) valid(proxy, admin netip.AddrPort) bool {
	addr, err := netip.ParseAddrPort(m.Listen)
	if err != nil || addr.Port() == 0 || addr == proxy || addr == admin || len(m.Repositories) == 0 {
		return false
	}
	for _, name := range m.Repositories {
		image, ok := strings.CutPrefix(name, "library/")
		ref, err := domain.ParseReference("hub/" + name)
		if !ok || strings.Contains(image, "/") || err != nil || ref.Path != name {
			return false
		}
	}
	return true
}

type Config struct {
	Peer   *peer.Config   `yaml:"peer"`
	Gossip *gossip.Config `yaml:"gossip"`
	Proxy  *Proxy         `yaml:"proxy"`
	Node   struct {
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
	admin, err := netip.ParseAddrPort(c.Admin.Listen)
	if err != nil || admin.Port() == 0 {
		return c, fmt.Errorf("admin.listen requires IP and nonzero port")
	}
	if c.Peer != nil && (c.Proxy == nil || c.Gossip == nil) {
		return c, fmt.Errorf("peer requires proxy and gossip")
	}
	if p := c.Proxy; p != nil {
		if p.MaxConcurrent < 0 || p.MaxQueued < 0 || p.MaxSubscribers < 0 || p.QuotaBytes < 0 {
			return c, fmt.Errorf("negative proxy limit")
		}
		addr, err := netip.ParseAddrPort(p.Listen)
		if err != nil || addr.Port() == 0 || p.CertFile == "" || p.KeyFile == "" || p.UsersFile == "" || p.ACLFile == "" || p.Storage == "" || len(p.Registries) == 0 {
			return c, fmt.Errorf("incomplete proxy configuration")
		}
		if p.DockerMirror != nil && !p.DockerMirror.valid(addr, admin) {
			return c, fmt.Errorf("docker_mirror requires a separate listener and exact library repositories")
		}
	}
	return c, nil
}
