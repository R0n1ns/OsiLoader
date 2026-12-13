package metadata

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/storage/cas"
)

func openIndex(t *testing.T, root string) *Index {
	t.Helper()
	idx, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := idx.Close(); err != nil {
			t.Error(err)
		}
	})
	return idx
}

func TestAtomicSnapshot(t *testing.T) {
	root := t.TempDir()
	idx := openIndex(t, root)
	d := digest.FromString("abc")
	if err := idx.Record(d, 3); err != nil {
		t.Fatal(err)
	}
	first, err := idx.Lookup(d)
	if err != nil || first.Size != 3 || first.Created.IsZero() {
		t.Fatal(first, err)
	}
	if err := idx.Reconcile(map[digest.Digest]int64{"bad": 1}); err == nil {
		t.Fatal("invalid snapshot")
	}
	if err := idx.Record(d, -1); err == nil {
		t.Fatal("negative size")
	}
	if err := idx.Reconcile(map[digest.Digest]int64{d: 3}); err != nil {
		t.Fatal(err)
	}
	if got, err := idx.Lookup(d); err != nil || got != first {
		t.Fatal("rollback or timestamps", got, err)
	}
	if err := idx.Record(d, 3); err != nil {
		t.Fatal(err)
	}
	if err := idx.Reconcile(map[digest.Digest]int64{d: 4}); err != nil {
		t.Fatal(err)
	}
	if got, err := idx.Lookup(d); err != nil || got.Size != 4 || got.Created != first.Created {
		t.Fatal(got, err)
	}
	if err := idx.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := idx.Lookup(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := decode([]byte{1}); err == nil {
		t.Fatal("corrupt metadata")
	}
	if _, err := Open(root + "/metadata.db"); err == nil {
		t.Fatal("file as root")
	}
	if _, err := Open(root); err == nil {
		t.Fatal("multiple owners")
	}
}

func TestRestartAfterRename(t *testing.T) {
	root := t.TempDir()
	d := digest.FromString("abc")
	t.Run("publish", func(t *testing.T) {
		idx := openIndex(t, root)
		s, err := cas.Open(root, idx)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Put(t.Context(), d, 3, strings.NewReader("abc")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("simulate missing transaction", func(t *testing.T) {
		idx := openIndex(t, root)
		if got, err := idx.Lookup(d); err != nil || got.Size != 3 {
			t.Fatal(got, err)
		}
		if err := idx.Forget(d); err != nil {
			t.Fatal(err)
		}
	})
	idx := openIndex(t, root)
	s, err := cas.Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := idx.Lookup(d); err != nil || got.Size != 3 {
		t.Fatal(got, err)
	}
	if err = s.Delete(d); err != nil {
		t.Fatal(err)
	}
	if _, err := idx.Lookup(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
