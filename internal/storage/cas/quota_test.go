package cas

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
)

type faultIndex struct {
	memoryIndex
	badList, badWrite bool
}

func (i *faultIndex) Oldest() ([]digest.Digest, error) {
	if i.badList {
		return nil, io.ErrClosedPipe
	}
	return i.memoryIndex.Oldest()
}
func (i *faultIndex) Record(d digest.Digest, size int64) error {
	if i.badWrite {
		return io.ErrClosedPipe
	}
	return i.memoryIndex.Record(d, size)
}

func TestQuota(t *testing.T) {
	idx := &faultIndex{memoryIndex: memoryIndex{}}
	root := t.TempDir()
	s, e := OpenWithQuota(root, idx, 10)
	if e != nil {
		t.Fatal(e)
	}
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	put := func(body string) error {
		return s.Put(t.Context(), digest.FromString(body), int64(len(body)), strings.NewReader(body))
	}
	check(put("123456"))
	d := digest.FromString("123456")
	idx.badWrite = true
	f, e := s.Read(d)
	check(e)
	idx.badWrite = false
	if e = s.Delete(d); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if e = put("12345"); !errors.Is(e, ErrQuota) {
		t.Fatal(e)
	}
	check(put("abc"))
	check(put("xyz"))
	if used, evicted, _ := s.Stats(); used != 9 || evicted != 1 {
		t.Fatal(used, evicted)
	}
	if s.used != 9 || s.reserved != 0 {
		t.Fatal(s.used, s.reserved)
	}
	data, e := io.ReadAll(f)
	check(e)
	if string(data) != "123456" {
		t.Fatal(string(data))
	}
	check(f.Close())
	check(f.Close())
	idx.badList = true
	check(put("x"))
	if _, e = OpenWithQuota(root, idx, 5); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal(e)
	}
	idx.badList = false
	check(put("abcdefghi"))
	if len(idx.memoryIndex) != 1 || s.used != 9 {
		t.Fatal(idx)
	}
	if e = put("abcdefghijk"); !errors.Is(e, ErrQuota) {
		t.Fatal(e)
	}
}

func TestScrub(t *testing.T) {
	idx := memoryIndex{}
	s, e := Open(t.TempDir(), idx)
	if e != nil {
		t.Fatal(e)
	}
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	d := digest.FromString("abc")
	put := func() { check(s.Put(t.Context(), d, 3, strings.NewReader("abc"))) }
	put()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e = s.Scrub(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	p, e := s.path(d)
	check(e)
	check(os.WriteFile(p, []byte("bad"), 0600))
	f, e := s.Read(d)
	check(e)
	check(s.Scrub(t.Context()))
	if _, e = s.Read(d); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	check(f.Close())
	if s.used != 0 || len(idx) != 0 {
		t.Fatal(idx)
	}
	put()
	check(os.Remove(p))
	check(s.Scrub(t.Context()))
	if len(idx) != 0 {
		t.Fatal(idx)
	}
	put()
	check(s.Scrub(t.Context()))
	if len(idx) != 1 {
		t.Fatal(idx)
	}
}

func TestReservation(t *testing.T) {
	s, e := OpenWithQuota(t.TempDir(), memoryIndex{}, 10)
	if e != nil {
		t.Fatal(e)
	}
	r, w := io.Pipe()
	defer func() { _ = w.Close(); _ = r.Close() }()
	done := make(chan error, 1)
	go func() { done <- s.Put(t.Context(), digest.FromString("abcdef"), 6, r) }()
	if _, e = io.WriteString(w, "abc"); e != nil {
		t.Fatal(e)
	}
	if e = s.Put(t.Context(), digest.FromString("12345"), 5, strings.NewReader("12345")); !errors.Is(e, ErrQuota) {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; !errors.Is(e, ErrIntegrity) || s.reserved != 0 {
		t.Fatal(e)
	}
}

func TestRecordFailureAfterRename(t *testing.T) {
	root := t.TempDir()
	idx := &faultIndex{memoryIndex: memoryIndex{}, badWrite: true}
	s, err := Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromString("test")
	if err = s.Put(t.Context(), d, 4, strings.NewReader("test")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err = s.Read(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if used, _, _ := s.Stats(); used != 0 || s.reserved != 0 {
		t.Fatal(used, s.reserved)
	}
	idx.badWrite = false
	reopened, err := Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.memoryIndex) != 0 {
		t.Fatal(idx.memoryIndex)
	}
	if err = reopened.Put(t.Context(), d, 4, strings.NewReader("test")); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentScrubAndEviction(t *testing.T) {
	s, err := OpenWithQuota(t.TempDir(), memoryIndex{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	put := func(data string) digest.Digest {
		d := digest.FromString(data)
		if e := s.Put(t.Context(), d, int64(len(data)), strings.NewReader(data)); e != nil {
			t.Error(e)
		}
		return d
	}
	pinned := put("one")
	put("other")
	f, err := s.Read(pinned)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err = os.WriteFile(f.Name(), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	group.Go(func() {
		if err := s.Scrub(t.Context()); err != nil {
			t.Error(err)
		}
	})
	fresh := digest.FromString("new!")
	var evictionErr error
	group.Go(func() {
		evictionErr = s.Put(t.Context(), fresh, 4, strings.NewReader("new!"))
	})
	group.Wait()
	// Scrub may temporarily pin the only eviction candidate. The same
	// operation must succeed after Scrub releases that pin.
	if errors.Is(evictionErr, ErrQuota) {
		evictionErr = s.Put(t.Context(), fresh, 4, strings.NewReader("new!"))
	}
	if evictionErr != nil {
		t.Fatal(evictionErr)
	}
	if _, err = s.Read(pinned); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	nf, err := s.Read(fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := nf.Close(); err != nil {
			t.Error(err)
		}
	}()
	raw, err := io.ReadAll(nf)
	if err != nil || string(raw) != "new!" {
		t.Fatal(string(raw), err)
	}
	if used, _, _ := s.Stats(); used != 4 {
		t.Fatal(used)
	}
}

type saveTouches func(map[digest.Digest]time.Time) error

func (f saveTouches) Touch(times map[digest.Digest]time.Time) error { return f(times) }

func TestFlushAccessSkipsUntouchedAndEvicted(t *testing.T) {
	s, err := Open(t.TempDir(), memoryIndex{})
	if err != nil {
		t.Fatal(err)
	}
	keep, remove := digest.FromString("keep"), digest.FromString("drop")
	for _, body := range []string{"keep", "drop"} {
		if err = s.Put(t.Context(), digest.FromString(body), 4, strings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Scrub(t.Context()); err != nil {
		t.Fatal(err)
	}
	flush := saveTouches(func(map[digest.Digest]time.Time) error { t.Fatal("scrub recorded access"); return nil })
	if err = s.FlushAccess(flush); err != nil {
		t.Fatal(err)
	}
	for _, d := range []digest.Digest{keep, remove} {
		f, e := s.Read(d)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if err = s.Delete(remove); err != nil {
		t.Fatal(err)
	}
	flush = func(times map[digest.Digest]time.Time) error {
		if len(times) != 1 || times[keep].IsZero() {
			t.Fatal(times)
		}
		return io.ErrClosedPipe
	}
	if err = s.FlushAccess(flush); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}
