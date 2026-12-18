// Package download coalesces requests after each caller has been authorized.
package download

import (
	"container/list"
	"context"
	"errors"
	"sync"

	"github.com/opencontainers/go-digest"
)

var ErrBusy = errors.New("download capacity exceeded")

type transfer struct {
	key       digest.Digest
	source    string
	work      func(context.Context) error
	done      chan struct{}
	pending   *list.Element
	cancel    context.CancelFunc
	waiters   int
	abandoned bool
	err       error
}

type Manager struct {
	mu              sync.Mutex
	active          map[digest.Digest]*transfer
	pending         list.List
	running         int
	waiting         int
	limit           int
	queueLimit      int
	subscriberLimit int
	closed          bool
	workers         sync.WaitGroup
}

func New(limit int) *Manager { return NewWithLimits(limit, 128, 128) }

func NewWithLimits(limit, queue, subscribers int) *Manager {
	if limit <= 0 {
		limit = 8
	}
	if queue <= 0 {
		queue = 128
	}
	if subscribers <= 0 {
		subscribers = 128
	}
	return &Manager{active: make(map[digest.Digest]*transfer), limit: limit, queueLimit: queue, subscriberLimit: subscribers}
}

func (m *Manager) Do(ctx context.Context, key digest.Digest, work func(context.Context) error) error {
	return m.DoFrom(ctx, key, "", work)
}

// DoFrom retries once when work inherited from another authorized source fails.
func (m *Manager) DoFrom(ctx context.Context, key digest.Digest, source string, work func(context.Context) error) error {
	err, retry := m.do(ctx, key, source, work)
	if retry {
		err, _ = m.do(ctx, key, source, work)
	}
	return err
}

func (m *Manager) do(ctx context.Context, key digest.Digest, source string, work func(context.Context) error) (error, bool) {
	if err := ctx.Err(); err != nil {
		return err, false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return context.Canceled, false
	}
	job := m.active[key]
	if job == nil {
		if m.running == m.limit && m.pending.Len() >= m.queueLimit {
			m.mu.Unlock()
			return ErrBusy, false
		}
		job = &transfer{key: key, source: source, work: work, done: make(chan struct{})}
		m.active[key] = job
		if m.running < m.limit {
			m.start(job)
		} else {
			job.pending = m.pending.PushBack(job)
		}
	} else if job.waiters >= m.subscriberLimit {
		m.mu.Unlock()
		return ErrBusy, false
	}
	job.waiters++
	m.waiting++
	m.mu.Unlock()

	select {
	case <-job.done:
		return job.err, job.err != nil && (job.abandoned || job.source != source)
	case <-ctx.Done():
		m.mu.Lock()
		if m.active[key] == job {
			job.waiters--
			m.waiting--
			if job.waiters == 0 {
				if job.pending != nil {
					m.pending.Remove(job.pending)
					m.finish(job, ctx.Err())
				} else {
					job.abandoned = true
					job.cancel()
				}
			}
		}
		m.mu.Unlock()
		return ctx.Err(), false
	}
}

// start and finish are called with mu held.
func (m *Manager) start(job *transfer) {
	ctx, cancel := context.WithCancel(context.Background())
	job.cancel = cancel
	m.running++
	m.workers.Go(func() {
		defer cancel()
		err := ctx.Err()
		if err == nil {
			err = job.work(ctx)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.running--
		m.finish(job, err)
		if !m.closed && m.pending.Len() > 0 {
			next := m.pending.Front().Value.(*transfer)
			m.pending.Remove(next.pending)
			next.pending = nil
			m.start(next)
		}
	})
}

func (m *Manager) finish(job *transfer, err error) {
	delete(m.active, job.key)
	m.waiting -= job.waiters
	job.err = err
	close(job.done)
}

func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func (m *Manager) Queued() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending.Len()
}

func (m *Manager) Waiting() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return max(0, m.waiting-m.running)
}

// Close stops queued and active transfers before closing the storage index.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, job := range m.active {
		if job.pending != nil {
			m.pending.Remove(job.pending)
			m.finish(job, context.Canceled)
		} else {
			job.cancel()
		}
	}
	m.mu.Unlock()
	m.workers.Wait()
}
