package cas

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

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
	if _, e = s.Read(d); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal(e)
	}
	idx.badWrite = false
	f, e := s.Read(d)
	check(e)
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
	if e = put("x"); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal(e)
	}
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
