// Package auth authenticates proxy users independently of registry credentials.
package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"

	"osiServ/internal/domain"
)

var ErrConfig = errors.New("invalid authentication configuration")
var ErrDenied = errors.New("repository access denied")

type policy struct {
	Pull []string `yaml:"pull"`
}
type Access struct {
	users map[string][]byte
	rules map[string]policy
	slots chan struct{}
}

func Load(usersFile, aclFile string) (*Access, error) {
	users, err := os.ReadFile(usersFile)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(aclFile)
	if err != nil {
		return nil, err
	}
	return parse(users, data)
}

func parse(users, acl []byte) (*Access, error) {
	var rules struct {
		Users map[string]policy `yaml:"users"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(acl))
	dec.KnownFields(true)
	if dec.Decode(&rules) != nil || dec.Decode(new(any)) != io.EOF || len(rules.Users) == 0 {
		return nil, ErrConfig
	}
	a := &Access{users: make(map[string][]byte), rules: rules.Users, slots: make(chan struct{}, 8)}
	scan := bufio.NewScanner(bytes.NewReader(users))
	for scan.Scan() {
		name, hash, ok := strings.Cut(scan.Text(), ":")
		if !ok || name == "" || a.users[name] != nil || len(hash) != 60 {
			return nil, ErrConfig
		}
		if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return nil, ErrConfig
		}
		a.users[name] = []byte(hash)
	}
	if scan.Err() != nil {
		return nil, ErrConfig
	}
	for name, rule := range rules.Users {
		if a.users[name] == nil {
			return nil, ErrConfig
		}
		for _, pattern := range rule.Pull {
			if pattern == "*" {
				continue
			}
			raw := strings.TrimSuffix(pattern, "/*")
			if raw != pattern {
				raw += "/app"
			}
			r, err := domain.ParseReference(raw)
			if err != nil || r.Alias+"/"+r.Path != raw {
				return nil, ErrConfig
			}
		}
	}
	return a, nil
}

// Authenticate requires TLS even when called outside the normal listener.
func (a *Access) Authenticate(r *http.Request) (string, bool) {
	user, password, ok := r.BasicAuth()
	if r.TLS == nil || !ok || password == "" || len(password) > 72 || a.users[user] == nil {
		return "", false
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-r.Context().Done():
		return "", false
	}
	if bcrypt.CompareHashAndPassword(a.users[user], []byte(password)) != nil {
		return "", false
	}
	return user, true
}

func (a *Access) Allowed(user string, repo domain.Repository) bool {
	path := repo.Alias + "/" + repo.Path
	parsed, err := domain.ParseReference(path)
	if err != nil || parsed.Repository != repo {
		return false
	}
	for _, rule := range a.rules[user].Pull {
		if rule == "*" || path == rule || strings.HasSuffix(rule, "/*") && strings.HasPrefix(path, strings.TrimSuffix(rule, "*")) {
			return true
		}
	}
	return false
}

// A successful HEAD from the configured upstream is proof of membership.
// Do not use global CAS existence as a substitute for this check.
type Source interface {
	Blob(context.Context, domain.Repository, digest.Digest, bool) (*http.Response, error)
}

func (a *Access) CheckBlob(ctx context.Context, user string, repo domain.Repository, d digest.Digest, src Source) (int64, error) {
	if !a.Allowed(user, repo) {
		return 0, ErrDenied
	}
	return VerifyBlob(ctx, repo, d, src)
}

// VerifyBlob requires the caller to have already authorized the repository.
func VerifyBlob(ctx context.Context, repo domain.Repository, d digest.Digest, src Source) (int64, error) {
	if _, err := domain.ParseDigest(d.String()); err != nil {
		return 0, err
	}
	resp, err := src.Blob(ctx, repo, d, true)
	if err != nil {
		return 0, err
	}
	if err = resp.Body.Close(); err != nil {
		return 0, err
	}
	got := resp.Header.Get("Docker-Content-Digest")
	if resp.StatusCode != http.StatusOK || got != "" && got != d.String() {
		return 0, ErrDenied
	}
	return resp.ContentLength, nil
}

func ServerTLS(certFile, keyFile string) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, ErrConfig
	}
	now := time.Now()
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return nil, ErrConfig
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
}

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func LoadCredentials(path string) (Credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || c.Username == "" || c.Password == "" || strings.Contains(c.Username, ":") {
		return Credentials{}, ErrConfig
	}
	return c, nil
}
