package domain

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

func FuzzParseDigest(f *testing.F) {
	valid := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	for _, raw := range []string{
		valid, "", valid[:len(valid)-1], valid + "0", valid + "\n",
		strings.ToUpper(valid), "sha256:" + strings.Repeat("A", 64),
		"sha256:" + strings.Repeat("0", 63) + "g",
		"sha256:" + strings.Repeat("0", 62) + "é",
		"sha512:" + strings.Repeat("0", 128), valid[:8] + ":" + valid[9:],
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		want, referenceErr := digest.Parse(raw)
		got, err := ParseDigest(raw)
		if referenceErr == nil && want.Algorithm() == digest.SHA256 && len(want.Encoded()) == 2*sha256.Size {
			if err != nil || got != want {
				t.Fatalf("ParseDigest(%q) = %q, %v, want %q", raw, got, err, want)
			}
			return
		}
		if got != "" || !errors.Is(err, ErrDigest) {
			t.Fatalf("ParseDigest(%q) = %q, %v, want ErrDigest", raw, got, err)
		}
	})
}

func TestReference(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	for _, suffix := range []string{"", ":latest", "@" + d} {
		r, err := ParseReference("corp/org/team/app" + suffix)
		if err != nil || r.Alias != "corp" || r.Path != "org/team/app" || r.Tag != "latest" && r.Digest.String() != d {
			t.Fatal(r, err)
		}
	}
	for _, bad := range []string{"app", "A/team", "hub/../a", "hub//team", "hub/a@sha256:1", "hub/a:", "hub/A/b", "hub/a@sha512:" + strings.Repeat("a", 128)} {
		if _, err := ParseReference(bad); err == nil {
			t.Error(bad)
		}
	}
}

func TestDescriptors(t *testing.T) {
	d := "sha256:" + strings.Repeat("f", 64)
	desc := `{"digest":"` + d + `","size":12,"mediaType":"application/octet-stream"}`
	m := `{"schemaVersion":2,"config":` + desc + `,"layers":[` + desc + `]}`
	idx := `{"schemaVersion":2,"manifests":[` + strings.TrimSuffix(desc, "}") + `,"platform":{"architecture":"amd64","os":"linux"}},` + strings.TrimSuffix(desc, "}") + `,"platform":{"architecture":"arm64","os":"linux"}}]}`
	for kind, body := range map[string]string{v1.MediaTypeImageManifest: m, DockerManifest: m, v1.MediaTypeImageIndex: idx, DockerList: idx} {
		refs, err := Descriptors(kind, []byte(body))
		if err != nil || len(refs) != 2 || refs[1].Digest.String() != d {
			t.Fatal(kind, err)
		}
		if body == idx && refs[1].Platform.Architecture != "arm64" {
			t.Fatal("lost platform")
		}
		for _, bad := range []string{"{}", strings.ReplaceAll(body, d, "sha256:ab"), strings.ReplaceAll(body, "12", "-1")} {
			if _, err := Descriptors(kind, []byte(bad)); err == nil {
				t.Error(bad)
			}
		}
	}
	if _, err := Descriptors("text/html", nil); err == nil {
		t.Fatal("unknown format")
	}
}

func FuzzReference(f *testing.F) {
	f.Add("hub/library/nginx:v1")
	f.Add("corp/abc@sha256:" + strings.Repeat("0", 64))
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseReference(s)
		if err == nil && (r.Path == "" || strings.Contains(r.Path, "/../")) {
			t.Fatal(s)
		}
		if d, err := ParseDigest(s); err == nil && len(d) != 71 {
			t.Fatal(s)
		}
	})
}
