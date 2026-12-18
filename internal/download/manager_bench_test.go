package download

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
)

func BenchmarkConcurrent(b *testing.B) {
	for _, keys := range []int{1, 25, 1000} {
		b.Run(fmt.Sprint(keys), func(b *testing.B) {
			clients := max(keys, 25)
			digests := make([]digest.Digest, clients)
			for i := range digests {
				digests[i] = digest.FromString(fmt.Sprint(i % keys))
			}
			b.ReportAllocs()
			for b.Loop() {
				m := New(2)
				ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
				var group sync.WaitGroup
				for _, key := range digests {
					group.Go(func() {
						_ = m.Do(ctx, key, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
					})
				}
				group.Wait()
				cancel()
				m.Close()
			}
		})
	}
}
