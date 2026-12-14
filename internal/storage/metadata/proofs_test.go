package metadata

import (
	"errors"
	"os"
	"osiServ/internal/domain"
	"testing"
)

func TestProofs(t *testing.T) {
	root := t.TempDir()
	r := domain.Repository{Alias: "corp", Path: "team/app"}
	db, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	configure := func(url string) { check(db.ConfigureProofs(map[string]string{"corp": url})) }
	missing := func(repo domain.Repository) {
		t.Helper()
		if _, e := db.Proof(repo, "key"); !errors.Is(e, os.ErrNotExist) {
			t.Fatal(e)
		}
	}
	missing(r)
	configure("one")
	check(db.SaveProof(r, "key", []byte("ok")))
	check(db.Close())
	db, err = Open(root)
	check(err)
	defer func() { check(db.Close()) }()
	configure("one")
	v, err := db.Proof(r, "key")
	check(err)
	if string(v) != "ok" {
		t.Fatal(v)
	}
	missing(domain.Repository{Alias: "corp", Path: "team/other"})
	missing(domain.Repository{Alias: "hub", Path: r.Path})
	configure("two")
	configure("one")
	missing(r)
	check(db.SaveProof(r, "key", v))
	check(db.SaveProof(r, "key", v))
	check(db.SaveProof(r, "key", nil))
	missing(r)
	check(db.SaveProof(r, "key", v))
	if db.SaveProof(domain.Repository{Alias: "removed"}, "key", nil) == nil {
		t.Fatal("expected invalidation error")
	}
	missing(r)
}
