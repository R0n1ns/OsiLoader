package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetrics(t *testing.T) {
	m := New()
	m.Gauge("active", "active", func() float64 { return 1 })
	m.Counter("events_total", "events", func() float64 { return 2 })
	var logs bytes.Buffer
	h := m.Wrap(slog.New(slog.NewJSONHandler(&logs, nil)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.Lookup(true)
		m.Send(w, r, strings.NewReader("abc"), false)
	}))
	for i := range 100 {
		r := httptest.NewRequest("GET", fmt.Sprintf("/secret/%d", i), nil)
		r.SetBasicAuth("sensitive", "credential")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Header().Get("X-Request-ID") == "" || w.Body.String() != "abc" {
			t.Fatal(w)
		}
	}
	r := httptest.NewRequest("GET", "/metrics", nil)
	m.Send(httptest.NewRecorder(), r, strings.NewReader("abc"), true)
	m.Lookup(false)
	bad := errors.New("bad blob")
	err := m.Attempt(Peer, bad, func(wrap func(io.Reader) io.Reader) error {
		_, e := io.Copy(io.Discard, wrap(strings.NewReader("abc")))
		if e != nil {
			return e
		}
		return bad
	})
	if !errors.Is(err, bad) {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, r)
	data := w.Body.String()
	for _, want := range []string{`osiserv_request_seconds_count{status="200"} 100`, `osiserv_sent_bytes_total{destination="client"} 300`, `osiserv_received_bytes_total{source="peer"} 3`, "osiserv_integrity_errors_total 1", `osiserv_download_errors_total{source="peer"} 1`, "osiserv_active 1", "osiserv_events_total 2"} {
		if !strings.Contains(data, want) {
			t.Error("missing", want)
		}
	}
	for _, s := range []string{"secret", "sensitive", "credential"} {
		if strings.Contains(data+logs.String(), s) {
			t.Fatal("leak")
		}
	}
	if strings.Count(data, "osiserv_request_seconds_count{") != 1 {
		t.Fatal("unbounded labels")
	}
	var empty *Metrics
	empty.Lookup(true)
	empty.Send(httptest.NewRecorder(), r, strings.NewReader("abc"), false)
	if err = empty.Attempt(Registry, bad, func(wrap func(io.Reader) io.Reader) error {
		_, e := io.Copy(io.Discard, wrap(strings.NewReader("abc")))
		return e
	}); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkRequest(b *testing.B) {
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	r := httptest.NewRequest("GET", "/v2/", nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprint(enabled), func(b *testing.B) {
			var h http.Handler = next
			if enabled {
				h = New().Wrap(log, next)
			}
			b.ReportAllocs()
			for b.Loop() {
				h.ServeHTTP(httptest.NewRecorder(), r)
			}
		})
	}
}
