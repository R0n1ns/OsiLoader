package download

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
)

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(until) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCoalesce(t *testing.T) {
	for _, n := range []int{1, 10, 25, 50, 100} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			m := New(2)
			defer m.Close()
			key := digest.FromString("test")
			var calls atomic.Int32
			release := make(chan struct{})
			work := func(ctx context.Context) error {
				calls.Add(1)
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := make(chan error, 1)
			go func() { first <- m.Do(ctx, key, work) }()
			var wg sync.WaitGroup
			for i := 1; i < n; i++ {
				wg.Go(func() {
					if err := m.Do(t.Context(), key, work); err != nil {
						t.Error(err)
					}
				})
			}
			waitFor(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); j := m.active[key]; return j != nil && j.waiters == n })
			waitFor(t, func() bool { return m.Active() == 1 && m.Waiting() == n-1 })
			if n > 1 {
				cancel()
				if err := <-first; !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			}
			close(release)
			if n == 1 {
				if err := <-first; err != nil {
					t.Fatal(err)
				}
			}
			wg.Wait()
			if calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
		})
	}
}

func TestLimitsAndCancellation(t *testing.T) {
	m := New(3)
	defer m.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var wg sync.WaitGroup
	var active atomic.Int32
	for i := range 100 {
		wg.Go(func() {
			err := m.Do(ctx, digest.FromString(fmt.Sprint(i)), func(c context.Context) error {
				if active.Add(1) > 3 {
					t.Error("limit exceeded")
				}
				defer active.Add(-1)
				<-c.Done()
				return c.Err()
			})
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		})
	}
	waitFor(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.active) == 100 && active.Load() == 3 })
	cancel()
	wg.Wait()
	m.Close()
	if active.Load() != 0 || len(m.active) != 0 {
		t.Fatal("transfers still active")
	}
	if !errors.Is(m.Do(t.Context(), "", nil), context.Canceled) {
		t.Fatal("closed")
	}
	if !errors.Is(m.Do(ctx, "", nil), context.Canceled) {
		t.Fatal("canceled")
	}
}

func TestFailedTransferIsNotCached(t *testing.T) {
	m := New(0)
	defer m.Close()
	d := digest.FromString("retry")
	failed := errors.New("failed")
	if err := m.Do(t.Context(), d, func(context.Context) error { return failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if err := m.Do(t.Context(), d, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriberLimit(t *testing.T) {
	m := NewWithLimits(1, 1, 1)
	defer m.Close()
	started := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- m.Do(t.Context(), "shared", func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	<-started
	if err := m.Do(t.Context(), "shared", nil); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	m.Close()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if m.Active() != 0 || m.Queued() != 0 || m.Waiting() != 0 {
		t.Fatal("manager did not drain")
	}
}
