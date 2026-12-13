// Package cas stores immutable blobs under their SHA-256 digests.
// The caller owns the root exclusively and authorizes repository access.
package cas

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/domain"
)

var ErrIntegrity = errors.New("blob digest or length mismatch")

// Index implementations must support idempotent updates during reconciliation.
type Index interface {
	// Reconcile replaces the inventory without granting repository access.
	Reconcile(map[digest.Digest]int64) error
	Record(digest.Digest, int64) error
	Forget(digest.Digest) error
}

type Store struct {
	root  string
	index Index
	mu    sync.RWMutex
}

func Open(root string, index Index) (*Store, error) {
	if root == "" || index == nil {
		return nil, errors.New("storage root and index required")
	}
	for _, sub := range []string{"tmp", "blobs/sha256"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0700); err != nil {
			return nil, err
		}
	}
	s := &Store{root: root, index: index}
	tmp := filepath.Join(root, "tmp")
	parts, err := os.ReadDir(tmp)
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		if !part.Type().IsRegular() || !strings.HasPrefix(part.Name(), "blob-") {
			continue
		}
		if err := os.Remove(filepath.Join(tmp, part.Name())); err != nil {
			return nil, err
		}
	}
	inventory := make(map[digest.Digest]int64)
	err = filepath.WalkDir(filepath.Join(root, "blobs", "sha256"), func(path string, e os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if e.IsDir() {
			return nil
		}
		d := digest.Digest("sha256:" + e.Name())
		want, err := s.path(d)
		if err != nil || want != path || !e.Type().IsRegular() {
			return fmt.Errorf("unexpected CAS entry %q", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := digest.SHA256.Digester()
		n, err := io.Copy(h.Hash(), f)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if h.Digest() != d {
			return os.Remove(path)
		}
		inventory[d] = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = index.Reconcile(inventory); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) path(d digest.Digest) (string, error) {
	if _, err := domain.ParseDigest(d.String()); err != nil {
		return "", err
	}
	return filepath.Join(s.root, "blobs", "sha256", d.Encoded()[:2], d.Encoded()), nil
}

func (s *Store) Read(d digest.Digest) (*os.File, error) {
	p, err := s.path(d)
	if err != nil {
		return nil, err
	}
	// On Windows a concurrent open can fail while rename is publishing p.
	// Protect only the handle acquisition, never the body transfer.
	s.mu.RLock()
	defer s.mu.RUnlock()
	return os.Open(p)
}

func (s *Store) Delete(d digest.Digest) error {
	p, err := s.path(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.index.Forget(d)
}

type stream struct {
	ctx context.Context
	src io.Reader
}

func (r stream) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

// Put consumes a bounded stream. The caller cancels blocked network reads.
func (s *Store) Put(ctx context.Context, d digest.Digest, size int64, src io.Reader) (err error) {
	p, err := s.path(d)
	if err != nil {
		return err
	}
	if size < 0 || size == 1<<63-1 {
		return ErrIntegrity
	}
	f, err := os.CreateTemp(filepath.Join(s.root, "tmp"), "blob-*")
	if err != nil {
		return err
	}
	defer func() {
		if e := os.Remove(f.Name()); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}()
	hash := digest.SHA256.Digester()
	n, copyErr := io.Copy(io.MultiWriter(f, hash.Hash()), io.LimitReader(stream{ctx, src}, size+1))
	if copyErr == nil && (n != size || hash.Digest() != d) {
		copyErr = ErrIntegrity
	}
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if err = errors.Join(copyErr, f.Close()); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	// A concurrent writer may already have published this immutable blob.
	// Replacing it can break readers on Windows. Repair only the index.
	if info, statErr := os.Lstat(p); statErr == nil {
		if !info.Mode().IsRegular() || info.Size() != n {
			return ErrIntegrity
		}
		return s.index.Record(d, n)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err = os.Rename(f.Name(), p); err != nil {
		return fmt.Errorf("publish blob: %w", err)
	}
	return s.index.Record(d, n)
}
