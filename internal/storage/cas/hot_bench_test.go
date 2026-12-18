package cas_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/storage/cas"
	"osiServ/internal/storage/metadata"
)

func BenchmarkHotReads(b *testing.B) {
	root := b.TempDir()
	idx, err := metadata.Open(root)
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := idx.Close(); err != nil {
			b.Error(err)
		}
	}()
	store, err := cas.Open(root, idx)
	if err != nil {
		b.Fatal(err)
	}
	keys := make([]digest.Digest, 16)
	for i := range keys {
		data := fmt.Sprintf("layer-%d", i)
		keys[i] = digest.FromString(data)
		if err := store.Put(b.Context(), keys[i], int64(len(data)), strings.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			f, err := store.Read(keys[i%len(keys)])
			if err != nil {
				b.Error(err)
				return
			}
			if err = f.Close(); err != nil {
				b.Error(err)
				return
			}
			i++
		}
	})
}
