package cas

import (
	"container/list"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
)

const DefaultQuota int64 = 50 << 30

var ErrQuota = errors.New("insufficient cache space")
var ErrBusy = errors.New("blob in use")

type entry struct {
	position *list.Element
	accessed time.Time
	size     int64
	readers  int
	damaged  bool
}

// File pins an open blob until Close, even on systems that permit unlink.
type File struct {
	*os.File
	close func() error
}

func (f *File) Close() error { return f.close() }

func (s *Store) open(d digest.Digest, touch bool) (*File, error) {
	path, err := s.path(d)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	item := s.entries[d]
	if item == nil || item.damaged {
		s.mu.Unlock()
		return nil, os.ErrNotExist
	}
	item.readers++
	s.mu.Unlock()
	f, err := os.Open(path)
	if err != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		item.readers--
		if errors.Is(err, os.ErrNotExist) {
			item.damaged = true
		}
		if item.readers == 0 && item.damaged {
			err = errors.Join(err, s.remove(d))
		}
		return nil, err
	}
	if touch {
		s.mu.Lock()
		item.accessed = time.Now()
		s.lru.MoveToBack(item.position)
		s.mu.Unlock()
	}
	return &File{f, sync.OnceValue(func() error {
		e := f.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		item.readers--
		if item.readers == 0 && item.damaged {
			e = errors.Join(e, s.remove(d))
		}
		return e
	})}, nil
}

// Called with mu held. Reconcile recovers a crash between unlink and Forget.
func (s *Store) remove(d digest.Digest) error {
	p, e := s.path(d)
	if e != nil {
		return e
	}
	item := s.entries[d]
	if item != nil && item.readers != 0 {
		return ErrBusy
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if item != nil {
		s.used -= item.size
		s.lru.Remove(item.position)
		delete(s.entries, d)
	}
	return s.index.Forget(d)
}

func (s *Store) reserve(size int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if size > s.limit-s.reserved {
		return ErrQuota
	}
	available := s.limit - size - s.reserved
	if available-s.used <= s.limit/10 {
		// Floor of 75% without overflowing large int64 quotas.
		low := s.limit - s.limit/4
		if s.limit%4 != 0 {
			low--
		}
		target := max(int64(0), low-size-s.reserved)
		for pos := s.lru.Front(); pos != nil && s.used > target; {
			d := pos.Value.(digest.Digest)
			pos = pos.Next()
			if s.entries[d].readers == 0 {
				if err := s.remove(d); err != nil {
					return err
				}
				s.evictions++
			}
		}
		if s.used > available {
			return ErrQuota
		}
	}
	s.reserved += size
	return nil
}

func (s *Store) Stats() (int64, uint64, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used, s.evictions, s.corruptions
}

// Scrub reads one file at a time without advancing its LRU position.
func (s *Store) Scrub(ctx context.Context) error {
	s.mu.Lock()
	keys := make([]digest.Digest, 0, len(s.entries))
	for d := range s.entries {
		keys = append(keys, d)
	}
	s.mu.Unlock()
	for _, d := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := s.open(d, false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		hash := digest.SHA256.Digester()
		_, err = io.Copy(hash.Hash(), stream{ctx, f})
		if err == nil && hash.Digest() != d {
			s.mu.Lock()
			s.entries[d].damaged = true
			s.corruptions++
			s.mu.Unlock()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
