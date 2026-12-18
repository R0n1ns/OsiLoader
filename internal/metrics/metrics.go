// Package metrics owns one isolated Prometheus registry per proxy.
package metrics

import (
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	p "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Source int

const (
	Registry Source = iota
	Peer
	Local
)

func (s Source) name() string { return [...]string{"registry", "peer", "local"}[s] }

type Metrics struct {
	reg                      *p.Registry
	requests, downloads      *p.HistogramVec
	cache, in, out, failures *p.CounterVec
	digest                   p.Counter
	interrupted              *p.CounterVec
}

func New() *Metrics {
	r := p.NewRegistry()
	count := func(name, help, label string) *p.CounterVec {
		v := p.NewCounterVec(p.CounterOpts{Namespace: "osiserv", Name: name, Help: help}, []string{label})
		r.MustRegister(v)
		return v
	}
	durations := func(name, help, label string) *p.HistogramVec {
		v := p.NewHistogramVec(p.HistogramOpts{Namespace: "osiserv", Name: name, Help: help, Buckets: p.ExponentialBuckets(0.001, 4, 12)}, []string{label})
		r.MustRegister(v)
		return v
	}
	m := &Metrics{reg: r,
		requests:    durations("request_seconds", "Registry API request duration.", "status"),
		downloads:   durations("download_seconds", "Duration of each blob download attempt.", "source"),
		cache:       count("cache_requests_total", "Local CAS lookups for client blob GET.", "result"),
		in:          count("received_bytes_total", "Blob body bytes read including failed transfers.", "source"),
		interrupted: count("interrupted_responses_total", "Blob responses interrupted by a write error.", "destination"),
		out:         count("sent_bytes_total", "Blob body bytes sent.", "destination"),
		failures:    count("download_errors_total", "Failed blob download attempts.", "source"),
		digest:      p.NewCounter(p.CounterOpts{Name: "osiserv_integrity_errors_total", Help: "Blob transfer digest or length mismatches."}),
	}
	r.MustRegister(m.digest, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	for _, src := range []Source{Registry, Peer} {
		m.in.WithLabelValues(src.name())
		m.failures.WithLabelValues(src.name())
	}
	for _, res := range []string{"hit", "miss"} {
		m.cache.WithLabelValues(res)
	}
	return m
}
func (m *Metrics) Gauge(name, help string, f func() float64) {
	m.reg.MustRegister(p.NewGaugeFunc(p.GaugeOpts{Namespace: "osiserv", Name: name, Help: help}, f))
}
func (m *Metrics) Counter(name, help string, f func() float64) {
	m.reg.MustRegister(p.NewCounterFunc(p.CounterOpts{Namespace: "osiserv", Name: name, Help: help}, f))
}
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{MaxRequestsInFlight: 4})
}

func (m *Metrics) Lookup(hit bool) {
	if m == nil {
		return
	}
	result := "miss"
	if hit {
		result = "hit"
	}
	m.cache.WithLabelValues(result).Inc()
}

type body struct {
	io.Reader
	n int64
}

func (b *body) Read(buf []byte) (int, error) {
	n, e := b.Reader.Read(buf)
	b.n += int64(n)
	return n, e
}

// Attempt counts the body actually consumed, including a partial stream.
func (m *Metrics) Attempt(src Source, integrity error, work func(func(io.Reader) io.Reader) error) error {
	if m == nil {
		return work(func(r io.Reader) io.Reader { return r })
	}
	start := time.Now()
	var b body
	err := work(func(r io.Reader) io.Reader { b.Reader = r; return &b })
	m.in.WithLabelValues(src.name()).Add(float64(b.n))
	m.downloads.WithLabelValues(src.name()).Observe(time.Since(start).Seconds())
	if err != nil {
		m.failures.WithLabelValues(src.name()).Inc()
		if errors.Is(err, integrity) {
			m.digest.Inc()
		}
	}
	return err
}

type response struct {
	http.ResponseWriter
	code int
	n    int64
}

func (w *response) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *response) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.WriteHeader(200)
	}
	n, e := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, e
}
func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// streamWriter bounds each blocked write while allowing long responses that progress.
type streamWriter struct {
	http.ResponseWriter
	timeout time.Duration
	failed  bool
}

func (w *streamWriter) Write(b []byte) (int, error) {
	controller := http.NewResponseController(w.ResponseWriter)
	err := controller.SetWriteDeadline(time.Now().Add(w.timeout))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		w.failed = true
		return 0, err
	}
	n, err := w.ResponseWriter.Write(b)
	w.failed = w.failed || err != nil
	return n, err
}

func (m *Metrics) Send(w http.ResponseWriter, r *http.Request, f io.ReadSeeker, toPeer bool) {
	controller := http.NewResponseController(w)
	defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
	timeout := 2 * time.Minute
	if toPeer {
		timeout = 30 * time.Second
	}
	stream := &streamWriter{ResponseWriter: w, timeout: timeout}
	w = stream
	if m == nil {
		http.ServeContent(w, r, "", time.Time{}, f)
		return
	}
	dst := "client"
	if toPeer {
		dst = "peer"
	}
	rec := &response{ResponseWriter: w}
	http.ServeContent(rec, r, "", time.Time{}, f)
	if stream.failed {
		m.interrupted.WithLabelValues(dst).Inc()
	}
	if rec.code == 200 || rec.code == 206 {
		m.out.WithLabelValues(dst).Add(float64(rec.n))
	}
}
func (m *Metrics) Wrap(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := rand.Text()
		w.Header().Set("X-Request-ID", id)
		rec := &response{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.code == 0 {
			rec.code = 200
		}
		elapsed := time.Since(start)
		m.requests.WithLabelValues(strconv.Itoa(rec.code)).Observe(elapsed.Seconds())
		log.Info("registry request", "request_id", id, "status", rec.code, "bytes", rec.n, "duration", elapsed)
	})
}
