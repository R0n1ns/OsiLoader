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
	"testing"
	"testing/iotest"

	"github.com/opencontainers/go-digest"
)

type memoryIndex map[digest.Digest]int64

type unavailableIndex struct{ memoryIndex }

func (unavailableIndex) Reconcile(map[digest.Digest]int64) error { return io.ErrClosedPipe }

func TestFailures(t *testing.T) {
	root := t.TempDir()
	if _, err := Open(root, unavailableIndex{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	s, err := Open(root, memoryIndex{})
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromString("abc")
	p, err := s.path(d)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Dir(p), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(filepath.Dir(p), memoryIndex{}); err == nil {
		t.Fatal("root is a file")
	}
	if err = s.Put(t.Context(), d, 3, strings.NewReader("abc")); err == nil {
		t.Fatal("prefix is a file")
	}
	if err = os.Remove(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(p, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = s.Delete(d); err == nil {
		t.Fatal("unexpected directory removed")
	}
}

func (m memoryIndex) Reconcile(inv map[digest.Digest]int64) error {
	clear(m)
	for d, n := range inv {
		m[d] = n
	}
	return nil
}

func TestRecovery(t *testing.T) {
	root := t.TempDir()
	idx := memoryIndex{}
	if _, err := Open(root, nil); err == nil {
		t.Fatal("missing index")
	}
	s, err := Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromString("abc")
	if err = s.Put(t.Context(), d, 3, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	// Model abandonment before rename and a crash after rename before Record.
	orphan := filepath.Join(root, "tmp", "blob-interrupted")
	if err = os.WriteFile(orphan, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	clear(idx)
	idx[digest.FromString("missing")] = 42
	if _, err = Open(root, idx); err != nil || len(idx) != 1 || idx[d] != 3 {
		t.Fatal(err, idx)
	}
	if _, err = os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	p, err := s.path(d)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(root, idx); err != nil || len(idx) != 0 {
		t.Fatal(err, idx)
	}
	if _, err = s.Read(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "blobs", "sha256", "invalid"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(root, idx); err == nil {
		t.Fatal("invalid layout")
	}
	if _, err = Open(p, idx); err != nil {
		t.Fatal(err)
	}
	if err = s.Put(t.Context(), d, 3, strings.NewReader("abc")); err == nil {
		t.Fatal("rename conflict")
	}
	if err = s.Put(t.Context(), "invalid", 0, nil); err == nil {
		t.Fatal("invalid digest")
	}
	if err = os.Remove(filepath.Join(root, "tmp")); err != nil {
		t.Fatal(err)
	}
	if err = s.Put(t.Context(), d, 3, strings.NewReader("abc")); err == nil {
		t.Fatal("missing temp dir")
	}
}

func (m memoryIndex) Record(d digest.Digest, n int64) error { m[d] = n; return nil }
func (m memoryIndex) Oldest() ([]digest.Digest, error) {
	var keys []digest.Digest
	for d := range m {
		keys = append(keys, d)
	}
	return keys, nil
}
func (m memoryIndex) Forget(d digest.Digest) error { delete(m, d); return nil }

func TestStore(t *testing.T) {
	root := t.TempDir()
	index := memoryIndex{}
	s, err := Open(root, index)
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromString("abc")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = s.Put(ctx, d, 3, strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, bad := range []string{"a", "abd", "abcd"} {
		if err = s.Put(t.Context(), d, 3, strings.NewReader(bad)); !errors.Is(err, ErrIntegrity) {
			t.Fatal(err)
		}
	}
	if err = s.Put(t.Context(), d, 3, iotest.ErrReader(io.ErrUnexpectedEOF)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if _, err = s.Read(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err = s.Read("../test"); err == nil {
		t.Fatal("unsafe digest")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if e := s.Put(t.Context(), d, 3, strings.NewReader("abc")); e != nil {
				t.Error(e)
				return
			}
			f, e := s.Read(d)
			if e != nil {
				t.Error(e)
				return
			}
			data, e := io.ReadAll(f)
			if e != nil || string(data) != "abc" {
				t.Error(data, e)
			}
			if e = f.Close(); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	if len(index) != 1 || index[d] != 3 {
		t.Fatal(index)
	}
	f, err := s.Read(d)
	if err != nil {
		t.Fatal(err)
	}
	before, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(t.Context(), d, 3, strings.NewReader("abc")); err != nil {
		t.Error(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(f.Name())
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("duplicate put replaced a published file", err)
	}
	if err = s.Delete(d); err != nil || len(index) > 0 {
		t.Fatal(index, err)
	}
	if err = s.Delete("../test"); err == nil {
		t.Fatal("unsafe deletion")
	}
	if err = s.Put(t.Context(), d, -1, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	tmp := filepath.Join(root, "tmp")
	if files, e := os.ReadDir(tmp); e != nil || len(files) != 0 {
		t.Fatal(files, e)
	}
	if err = os.WriteFile(filepath.Join(tmp, "blob-crash"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(root, index); err != nil {
		t.Fatal(err)
	}
	if files, e := os.ReadDir(tmp); e != nil || len(files) != 0 {
		t.Fatal(files, e)
	}
}

type cancelAtEOF struct{ cancel context.CancelFunc }

func (r cancelAtEOF) Read([]byte) (int, error) {
	r.cancel()
	return 0, io.EOF
}

func TestCancelBeforePublish(t *testing.T) {
	idx := memoryIndex{}
	s, err := Open(t.TempDir(), idx)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := digest.FromString("abc")
	reader := io.MultiReader(strings.NewReader("abc"), cancelAtEOF{cancel})
	if err := s.Put(ctx, d, 3, reader); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := s.Read(d); !errors.Is(err, os.ErrNotExist) || len(idx) != 0 {
		t.Fatal(err, idx)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
func BenchmarkPut(b *testing.B) {
	for _, mb := range []int64{1, 100, 512} {
		b.Run(fmt.Sprintf("%dMiB", mb), func(b *testing.B) {
			n := mb << 20
			d, err := digest.FromReader(io.LimitReader(zeros{}, n))
			if err != nil {
				b.Fatal(err)
			}
			s, err := Open(b.TempDir(), memoryIndex{})
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(n)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := s.Put(b.Context(), d, n, io.LimitReader(zeros{}, n)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
