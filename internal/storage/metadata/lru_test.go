package metadata

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/storage/cas"
)

func TestPersistentLRU(t *testing.T) {
	root := t.TempDir()
	idx := openIndex(t, root)
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	s, err := cas.OpenWithQuota(root, idx, 100)
	check(err)
	put := func(ch string, n int) digest.Digest {
		t.Helper()
		data := strings.Repeat(ch, n)
		d := digest.FromString(data)
		check(s.Put(t.Context(), d, int64(n), strings.NewReader(data)))
		time.Sleep(2 * time.Millisecond)
		return d
	}
	a := put("a", 15)
	b := put("b", 15)
	put("c", 59)
	f, err := s.Read(a)
	check(err)
	check(f.Close())
	check(s.Scrub(t.Context()))
	keys, err := idx.Oldest()
	check(err)
	if len(keys) != 3 || keys[0] != b || keys[2] != a {
		t.Fatal(keys)
	}
	s, err = cas.OpenWithQuota(root, idx, 100)
	check(err)
	put("d", 1)
	if _, err = idx.Lookup(b); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	keys, err = idx.Oldest()
	check(err)
	var total int64
	for _, d := range keys {
		v, e := idx.Lookup(d)
		check(e)
		total += v.Size
	}
	if total != 75 {
		t.Fatal(total)
	}
	s, err = cas.OpenWithQuota(root, idx, 70)
	check(err)
	if _, err = idx.Lookup(a); err != nil {
		t.Fatal(err)
	}
	put("b", 15)
	// Crash after unlink, before the corresponding index transaction.
	f, err = s.Read(a)
	check(err)
	check(f.Close())
	check(os.Remove(f.Name()))
	_, err = cas.OpenWithQuota(root, idx, 70)
	check(err)
	if _, err = idx.Lookup(a); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
