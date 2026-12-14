// Package download coalesces requests after each caller has been authorized.
package download

import (
	"context"
	"sync"

	"github.com/opencontainers/go-digest"
)

type transfer struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	err     error
}

type Manager struct {
	mu      sync.Mutex
	active  map[digest.Digest]*transfer
	slots   chan struct{}
	closed  bool
	workers sync.WaitGroup
}

func New(limit int) *Manager {
	if limit <= 0 {
		limit = 8
	}
	return &Manager{active: make(map[digest.Digest]*transfer), slots: make(chan struct{}, limit)}
}

// Do waits for a verified publication. Work has its own context because
// the first request can end while other callers are still waiting.
func (m *Manager) Do(ctx context.Context, key digest.Digest, work func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return context.Canceled
	}
	job := m.active[key]
	if job == nil {
		shared, cancel := context.WithCancel(context.Background())
		job = &transfer{done: make(chan struct{}), cancel: cancel}
		m.active[key] = job
		m.workers.Go(func() { m.run(shared, key, job, work) })
	}
	job.waiters++
	m.mu.Unlock()
	select {
	case <-job.done:
		return job.err
	case <-ctx.Done():
		m.mu.Lock()
		job.waiters--
		if job.waiters == 0 && m.active[key] == job {
			delete(m.active, key)
			job.cancel()
		}
		m.mu.Unlock()
		return ctx.Err()
	}
}

func (m *Manager) run(ctx context.Context, key digest.Digest, job *transfer, work func(context.Context) error) {
	defer job.cancel()
	select {
	case m.slots <- struct{}{}:
		job.err = ctx.Err()
		if job.err == nil {
			job.err = work(ctx)
		}
		<-m.slots
	case <-ctx.Done():
		job.err = ctx.Err()
	}
	m.mu.Lock()
	if m.active[key] == job {
		delete(m.active, key)
	}
	close(job.done)
	m.mu.Unlock()
}

func (m *Manager) Active() int { return len(m.slots) }
func (m *Manager) Waiting() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for _, job := range m.active {
		total += job.waiters
	}
	return max(0, total-len(m.slots))
}

// Close stops queued and active transfers before closing the storage index.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, job := range m.active {
		job.cancel()
	}
	m.mu.Unlock()
	m.workers.Wait()
}
