// Package registry implements the pull subset of OCI Distribution.
package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	"osiServ/internal/auth"
	"osiServ/internal/domain"
	"osiServ/internal/download"
	"osiServ/internal/metrics"
	upstream "osiServ/internal/registry"
	"osiServ/internal/storage/cas"
)

type Source interface {
	auth.Source
	Manifest(context.Context, domain.Reference, string, bool) (*http.Response, error)
}

type Handler struct {
	Metrics *metrics.Metrics
	Proofs  interface {
		Proof(domain.Repository, string) ([]byte, error)
		SaveProof(domain.Repository, string, []byte) error
	}
	Peers interface {
		TryFetch(context.Context, digest.Digest, int64) bool
	}
	Access    *auth.Access
	Source    Source
	Store     *cas.Store
	Downloads *download.Manager
	mirror    []string
}

// DockerHubMirror shares verified content and download limits with the explicit
// proxy. It uses only an anonymous source and fresh upstream proof of access.
func (h Handler) DockerHubMirror(source Source, repositories []string) Handler {
	h.Access, h.Proofs = nil, nil
	h.Source = source
	h.mirror = append([]string{}, repositories...)
	return h
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": code, "message": http.StatusText(status)}}})
}

func (h Handler) upstreamError(w http.ResponseWriter, err error, unknown string) {
	switch {
	case errors.Is(err, download.ErrBusy):
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, "TOOMANYREQUESTS")
	case errors.Is(err, cas.ErrQuota):
		fail(w, 507, "UNKNOWN")
	case errors.Is(err, upstream.StatusError(404)):
		fail(w, 404, unknown)
	case errors.Is(err, auth.ErrDenied), errors.Is(err, upstream.StatusError(403)),
		h.mirror != nil && errors.Is(err, upstream.StatusError(401)):
		fail(w, 403, "DENIED")
	case errors.Is(err, upstream.StatusError(429)):
		fail(w, 429, "TOOMANYREQUESTS")
	default:
		fail(w, 502, "UNKNOWN")
	}
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	var user string
	if h.mirror == nil {
		var ok bool
		user, ok = h.Access.Authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="osiServ"`)
			fail(w, 401, "UNAUTHORIZED")
			return
		}
	} else if r.TLS == nil {
		fail(w, 403, "DENIED")
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "UNSUPPORTED")
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/v2/")
	if !ok {
		fail(w, 404, "NAME_UNKNOWN")
		return
	}
	if path == "" {
		w.WriteHeader(200)
		return
	}
	last := strings.LastIndexByte(path, '/')
	if last <= 0 || last == len(path)-1 {
		fail(w, 404, "NAME_UNKNOWN")
		return
	}
	sep := strings.LastIndexByte(path[:last], '/')
	if sep <= 0 {
		fail(w, 404, "NAME_UNKNOWN")
		return
	}
	name, kind, value := path[:sep], path[sep+1:last], path[last+1:]
	if h.mirror != nil {
		if !strings.Contains(name, "/") {
			name = "library/" + name
		}
		if !slices.Contains(h.mirror, name) {
			fail(w, 403, "DENIED")
			return
		}
		name = "hub/" + name
	}
	ref, err := domain.ParseReference(name)
	if err != nil || ref.Alias+"/"+ref.Path != name {
		fail(w, 400, "NAME_INVALID")
		return
	}
	if h.mirror == nil && !h.Access.Allowed(user, ref.Repository) {
		fail(w, 403, "DENIED")
		return
	}
	switch kind {
	case "manifests":
		delimiter := ":"
		if strings.Contains(value, ":") {
			delimiter = "@"
		}
		parsed, err := domain.ParseReference(name + delimiter + value)
		if err != nil || parsed.Repository != ref.Repository || parsed.Tag != value && parsed.Digest.String() != value {
			fail(w, 400, "MANIFEST_INVALID")
			return
		}
		h.manifest(w, r, parsed)
	case "blobs":
		d, err := domain.ParseDigest(value)
		if err != nil {
			fail(w, 400, "DIGEST_INVALID")
			return
		}
		h.blob(w, r, ref.Repository, d)
	default:
		fail(w, 404, "NAME_UNKNOWN")
	}
}

func (h Handler) manifest(w http.ResponseWriter, r *http.Request, ref domain.Reference) {
	// Resolve tags on every request. Hash the exact upstream representation,
	// including on HEAD when the registry may omit the digest.
	accept := strings.Join(r.Header.Values("Accept"), ", ")
	resp, err := h.Source.Manifest(r.Context(), ref, accept, false)
	cached := false
	if err != nil && ref.Digest != "" {
		if data := h.fallback(ref.Repository, "manifest/"+ref.Digest.String(), err); data != nil {
			media, body, ok := bytes.Cut(data, []byte{0})
			if ok && accepts(accept, string(media)) {
				resp = &http.Response{Header: http.Header{"Content-Type": {string(media)}}, Body: io.NopCloser(bytes.NewReader(body))}
				err = nil
				cached = true
			}
		}
	}
	if err != nil {
		h.upstreamError(w, err, "MANIFEST_UNKNOWN")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		fail(w, 502, "MANIFEST_INVALID")
		return
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	d := digest.FromBytes(raw)
	expected := resp.Header.Get("Docker-Content-Digest")
	if err != nil || ref.Digest != "" && ref.Digest != d || expected != "" && expected != d.String() {
		fail(w, 502, "MANIFEST_INVALID")
		return
	}
	if _, err = domain.Descriptors(media, raw); err != nil {
		fail(w, 502, "MANIFEST_INVALID")
		return
	}
	w.Header().Set("Docker-Content-Digest", d.String())
	if !cached && h.Proofs != nil {
		if err = h.Proofs.SaveProof(ref.Repository, "manifest/"+d.String(), append([]byte(media+"\x00"), raw...)); err != nil {
			fail(w, 500, "UNKNOWN")
			return
		}
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	if r.Method == "GET" {
		_, _ = io.Copy(w, bytes.NewReader(raw))
	}
}

func (h Handler) blob(w http.ResponseWriter, r *http.Request, repo domain.Repository, d digest.Digest) {
	size, err := auth.VerifyBlob(r.Context(), repo, d, h.Source)
	key := "blob/" + d.String()
	if err != nil {
		if value := h.fallback(repo, key, err); value != nil {
			size, err = strconv.ParseInt(string(value), 10, 64)
		}
	} else if size >= 0 && h.Proofs != nil {
		if e := h.Proofs.SaveProof(repo, key, []byte(strconv.FormatInt(size, 10))); e != nil {
			fail(w, 500, "UNKNOWN")
			return
		}
	}
	if err != nil {
		h.upstreamError(w, err, "BLOB_UNKNOWN")
		return
	}
	if size < 0 {
		fail(w, 502, "SIZE_INVALID")
		return
	}
	if r.Method == "HEAD" {
		w.Header().Set("Docker-Content-Digest", d.String())
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		return
	}
	file, err := h.Store.Read(d)
	h.Metrics.Lookup(err == nil)
	if errors.Is(err, os.ErrNotExist) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
		defer cancel()
		err = h.Downloads.DoFrom(ctx, d, repo.Alias+"/"+repo.Path, func(ctx context.Context) error {
			return h.fetch(ctx, repo, d, size)
		})
		if err != nil {
			h.upstreamError(w, err, "BLOB_UNKNOWN")
			return
		}
		file, err = h.Store.Read(d)
	}
	if err != nil {
		fail(w, 500, "UNKNOWN")
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Docker-Content-Digest", d.String())
	w.Header().Set("Content-Type", "application/octet-stream")
	h.Metrics.Send(w, r, file, false)
}

func (h Handler) fetch(ctx context.Context, repo domain.Repository, d digest.Digest, size int64) error {
	// Another request can populate CAS between the first miss and our turn.
	if f, err := h.Store.Read(d); err == nil {
		return f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if h.Peers != nil && h.Peers.TryFetch(ctx, d, size) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err := h.Metrics.Attempt(metrics.Registry, cas.ErrIntegrity, func(wrap func(io.Reader) io.Reader) error {
			resp, err := h.Source.Blob(ctx, repo, d, false)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			return h.Store.Put(ctx, d, size, wrap(resp.Body))
		})
		var status upstream.StatusError
		retry := errors.Is(err, upstream.ErrUpstream) || errors.Is(err, io.ErrUnexpectedEOF) || (errors.As(err, &status) && status >= 500)
		if !retry || attempt == 2 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After((100 * time.Millisecond) << attempt):
		}
	}
}
