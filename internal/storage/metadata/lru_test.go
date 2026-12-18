package metadata

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	bolt "go.etcd.io/bbolt"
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
	check(s.FlushAccess(idx))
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

func TestHotReadsUseOneBatchedTransaction(t *testing.T) {
	root := t.TempDir()
	idx := openIndex(t, root)
	store, err := cas.Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromString("test")
	if err = store.Put(t.Context(), d, 4, strings.NewReader("test")); err != nil {
		t.Fatal(err)
	}
	transaction := func() int {
		t.Helper()
		var id int
		if e := idx.db.View(func(tx *bolt.Tx) error { id = tx.ID(); return nil }); e != nil {
			t.Fatal(e)
		}
		return id
	}
	before := transaction()
	for range 10000 {
		f, e := store.Read(d)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if after := transaction(); after != before {
		t.Fatalf("hot reads committed %d transactions", after-before)
	}
	if err = store.FlushAccess(idx); err != nil {
		t.Fatal(err)
	}
	if after := transaction(); after != before+1 {
		t.Fatalf("expected one batched write, committed %d", after-before)
	}
}

func TestTouchPreservesMissingAndRollsBackOnMalformedRecord(t *testing.T) {
	idx := openIndex(t, t.TempDir())
	valid, missing, bad := digest.FromString("valid"), digest.FromString("missing"), digest.FromString("bad")
	if err := idx.Record(valid, 10); err != nil {
		t.Fatal(err)
	}
	before, err := idx.Lookup(valid)
	if err != nil {
		t.Fatal(err)
	}
	if err = idx.Touch(map[digest.Digest]time.Time{missing: time.Now(), valid: before.Accessed.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err = idx.Lookup(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err = idx.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(blobs)).Put([]byte(bad), []byte("malformed"))
	}); err != nil {
		t.Fatal(err)
	}
	if err = idx.Touch(map[digest.Digest]time.Time{valid: before.Accessed.Add(time.Hour), bad: time.Now()}); err == nil {
		t.Fatal("expected invalid metadata error")
	}
	if after, err := idx.Lookup(valid); err != nil || after != before {
		t.Fatal(after, err)
	}
}
