package registry

import (
	"errors"
	"mime"
	"osiServ/internal/domain"
	upstream "osiServ/internal/registry"
	"strconv"
	"strings"
)

// Only called after local ACL checks. A definitive denial invalidates a
// previous confirmation, including for a subsequent network outage.
func (h Handler) fallback(r domain.Repository, key string, err error) []byte {
	if h.Proofs == nil {
		return nil
	}
	var status upstream.StatusError
	if errors.As(err, &status) && (status == 401 || status == 403 || status == 404) {
		_ = h.Proofs.SaveProof(r, key, nil)
		return nil
	}
	if !errors.Is(err, upstream.ErrOffline) && (status < 500 || status >= 600) {
		return nil
	}
	data, e := h.Proofs.Proof(r, key)
	if e != nil {
		return nil
	}
	return data
}

func accepts(header, media string) bool {
	if header == "" {
		return true
	}
	best := -1
	allowed := false
	for _, part := range strings.Split(header, ",") {
		typ, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		rank := -1
		switch typ {
		case media:
			rank = 2
		case "application/*":
			rank = 1
		case "*/*":
			rank = 0
		}
		if rank <= best {
			continue
		}
		best = rank
		allowed = true
		if q, ok := params["q"]; ok {
			weight, e := strconv.ParseFloat(q, 64)
			allowed = e == nil && weight > 0 && weight <= 1
		}
	}
	return allowed
}
