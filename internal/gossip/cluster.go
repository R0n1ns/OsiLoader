// Package gossip manages encrypted LAN membership. A seed is a bootstrap
// address, not a coordinator. Loss of seeds never disables local pulls.
package gossip

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/memberlist"
)

type Config struct {
	Bind       string   `yaml:"bind"`
	Advertise  string   `yaml:"advertise"`
	Seeds      []string `yaml:"seeds"`
	SecretFile string   `yaml:"secret_file"`
}

type Cluster struct {
	live   *membership
	list   *memberlist.Memberlist
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
	err    error
}

// Copy values during callbacks. memberlist owns the node pointers and can
// change their addresses when a process rejoins with the same name.
type membership struct {
	inventory *inventory
	mu        sync.RWMutex
	addresses map[string]string
}

func (m *membership) NotifyJoin(n *memberlist.Node) { m.NotifyUpdate(n) }
func (m *membership) NotifyUpdate(n *memberlist.Node) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addresses[n.Name] = n.Address()
	if n.Name != m.inventory.local.Node && len(n.Meta) > 0 {
		m.inventory.index.Join(n.Name, string(n.Meta))
	}
}
func (m *membership) NotifyLeave(n *memberlist.Node) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addresses, n.Name)
	m.inventory.index.Leave(n.Name)
}

func Start(ctx context.Context, id string, c Config, log *slog.Logger) (*Cluster, error) {
	cfg, err := settings(id, c)
	if err != nil {
		return nil, err
	}
	return start(ctx, cfg, c.Seeds, 5*time.Second, log)
}

func settings(id string, c Config) (*memberlist.Config, error) {
	bind, err := netip.ParseAddrPort(c.Bind)
	if err != nil || id == "" {
		return nil, errors.New("invalid gossip.bind or node.id")
	}
	raw, err := os.ReadFile(c.SecretFile)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("gossip requires a base64 encoded 32-byte key")
	}
	cfg := memberlist.DefaultLANConfig()
	cfg.Name = id
	cfg.BindAddr = bind.Addr().String()
	cfg.BindPort = int(bind.Port())
	// Windows reserves different port ranges for TCP and UDP. Check both.
	if cfg.BindPort == 0 {
		port, err := dualPort(cfg.BindAddr)
		if err != nil {
			return nil, err
		}
		cfg.BindPort = port
	}
	cfg.AdvertisePort = cfg.BindPort
	if c.Advertise != "" {
		a, err := netip.ParseAddrPort(c.Advertise)
		if err != nil || a.Addr().IsUnspecified() || a.Port() == 0 {
			return nil, errors.New("invalid gossip.advertise")
		}
		cfg.AdvertiseAddr = a.Addr().String()
		cfg.AdvertisePort = int(a.Port())
	}
	cfg.SecretKey = key
	cfg.GossipVerifyIncoming = true
	cfg.GossipVerifyOutgoing = true
	cfg.DeadNodeReclaimTime = 5 * time.Second
	cfg.TCPTimeout = 2 * time.Second
	cfg.LogOutput = io.Discard
	return cfg, nil
}

func dualPort(host string) (int, error) {
	for range 16 {
		addr := net.JoinHostPort(host, fmt.Sprint(20000+rand.IntN(28000)))
		u, err := net.ListenPacket("udp", addr)
		if err != nil {
			continue
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		l, err := net.Listen("tcp", u.LocalAddr().String())
		_ = u.Close()
		if err == nil {
			return port, l.Close()
		}
	}
	return 0, errors.New("no available TCP/UDP port pair")
}

func start(parent context.Context, cfg *memberlist.Config, seeds []string, interval time.Duration, log *slog.Logger) (*Cluster, error) {
	live := &membership{addresses: make(map[string]string), inventory: newInventory(cfg.Name)}
	live.inventory.queue.NumNodes = func() int { live.mu.RLock(); defer live.mu.RUnlock(); return len(live.addresses) }
	cfg.Delegate = live.inventory
	cfg.Events = live
	list, err := memberlist.Create(cfg)
	if err != nil {
		return nil, fmt.Errorf("start membership: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	c := &Cluster{live: live, list: list, cancel: cancel, done: make(chan struct{})}
	log.Info("gossip listening", "node", cfg.Name, "address", list.LocalNode().Address())
	go func() {
		defer close(c.done)
		if len(seeds) == 0 {
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			// Keep retrying seeds even with live members to heal split clusters.
			for _, seed := range seeds {
				if ctx.Err() != nil {
					return
				}
				if _, err := list.Join([]string{seed}); err != nil {
					log.Debug("gossip seed unavailable", "node", cfg.Name, "seed", seed)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return c, nil
}

func (c *Cluster) Members() map[string]string {
	c.live.mu.RLock()
	defer c.live.mu.RUnlock()
	return maps.Clone(c.live.addresses)
}

func (c *Cluster) Close() error { return c.stop(true) }

func (c *Cluster) stop(graceful bool) error {
	c.once.Do(func() {
		c.cancel()
		<-c.done
		if graceful {
			c.err = c.list.Leave(time.Second)
		}
		c.err = errors.Join(c.err, c.list.Shutdown())
	})
	return c.err
}
