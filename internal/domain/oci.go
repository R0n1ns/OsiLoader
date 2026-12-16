package domain

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

var (
	ErrReference = errors.New("invalid registry reference")
	ErrDigest    = errors.New("invalid sha256 digest")
	ErrManifest  = errors.New("invalid image manifest or index")
	aliasPattern = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,62}$")
)

type Repository struct{ Alias, Path string }
type Reference struct {
	Repository
	Tag    string
	Digest digest.Digest
}

func ParseDigest(raw string) (digest.Digest, error) {
	const prefix = "sha256:"
	if len(raw) != len(prefix)+2*sha256.Size || !strings.HasPrefix(raw, prefix) {
		return "", ErrDigest
	}
	for i := len(prefix); i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return "", ErrDigest
	}
	return digest.Digest(raw), nil
}

// ParseReference expects the portion after the local proxy hostname.
func ParseReference(raw string) (Reference, error) {
	alias, rest, ok := strings.Cut(raw, "/")
	if !ok || !aliasPattern.MatchString(alias) {
		return Reference{}, ErrReference
	}
	parsed, err := reference.Parse("proxy.local/" + rest)
	named, ok := parsed.(reference.Named)
	if err != nil || !ok {
		return Reference{}, ErrReference
	}
	out := Reference{Repository: Repository{alias, reference.Path(named)}}
	if tagged, ok := parsed.(reference.Tagged); ok {
		out.Tag = tagged.Tag()
	}
	if hashed, ok := parsed.(reference.Digested); ok {
		out.Digest, err = ParseDigest(hashed.Digest().String())
		if err != nil {
			return Reference{}, err
		}
	} else if out.Tag == "" {
		out.Tag = "latest"
	}
	return out, nil
}

const (
	DockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	DockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// Descriptors returns only directly referenced children. Preserve the original
// bytes separately because re-encoding changes the content digest.
func Descriptors(media string, raw []byte) ([]v1.Descriptor, error) {
	var refs []v1.Descriptor
	switch media {
	case v1.MediaTypeImageManifest, DockerManifest:
		var m v1.Manifest
		if json.Unmarshal(raw, &m) != nil || m.SchemaVersion != 2 || m.Layers == nil || m.MediaType != "" && m.MediaType != media {
			return nil, ErrManifest
		}
		refs = append([]v1.Descriptor{m.Config}, m.Layers...)
	case v1.MediaTypeImageIndex, DockerList:
		var idx v1.Index
		if json.Unmarshal(raw, &idx) != nil || idx.SchemaVersion != 2 || idx.Manifests == nil || idx.MediaType != "" && idx.MediaType != media {
			return nil, ErrManifest
		}
		refs = idx.Manifests
	default:
		return nil, ErrManifest
	}
	for _, r := range refs {
		if _, err := ParseDigest(r.Digest.String()); err != nil || r.Size < 0 || r.MediaType == "" {
			return nil, ErrManifest
		}
	}
	return refs, nil
}
