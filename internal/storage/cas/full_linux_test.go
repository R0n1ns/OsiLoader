package cas

import (
	"errors"
	"io"
	"os"
	"syscall"
	"testing"

	"github.com/opencontainers/go-digest"
)

// Run only on a dedicated, size-limited tmpfs provided by the test container.
func TestFullDisk(t *testing.T) {
	if os.Getenv("OSISERV_TEST_TMPFS") != "1" {
		t.Skip("requires isolated 1 MiB tmpfs")
	}
	const root = "/cas-test"
	var fs syscall.Statfs_t
	if err := syscall.Statfs(root, &fs); err != nil || fs.Type != 0x01021994 || fs.Blocks*uint64(fs.Bsize) > 1<<20 {
		t.Fatal("expected small tmpfs", err)
	}
	idx := memoryIndex{}
	s, err := Open(root, idx)
	if err != nil {
		t.Fatal(err)
	}
	const n = 2 << 20
	d, err := digest.FromReader(io.LimitReader(zeros{}, n))
	if err != nil {
		t.Fatal(err)
	}
	err = s.Put(t.Context(), d, n, io.LimitReader(zeros{}, n))
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	if _, err = s.Read(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	files, err := os.ReadDir(root + "/tmp")
	if err != nil || len(files) != 0 || len(idx) != 0 {
		t.Fatal(files, idx, err)
	}
}
