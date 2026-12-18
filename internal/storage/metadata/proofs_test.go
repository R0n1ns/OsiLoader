package metadata

import (
	"encoding/binary"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"os"
	"osiServ/internal/domain"
	"path/filepath"
	"strings"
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
	check(db.SaveProof(r, "key", []byte("verified online")))
	missing(r)
}

func TestProofSessionRecovery(t *testing.T) {
	for _, mode := range []string{"unclean", "revoke error", "closed database", "legacy migration"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			repo := domain.Repository{Alias: "corp", Path: "team/app"}
			endpoints := map[string]string{"corp": "test"}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			idx, err := Open(root)
			check(err)
			check(idx.ConfigureProofs(endpoints))
			check(idx.SaveProof(repo, "manifest", []byte("trusted")))
			switch mode {
			case "unclean":
				check(idx.db.Close())
			case "closed database":
				check(idx.db.Close())
				if err = idx.SaveProof(repo, "manifest", nil); !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
					t.Fatal(err)
				}
				if !idx.proofsDisabled {
					t.Fatal("failed revocation did not disable proofs")
				}
			case "revoke error":
				// Use an absent alias to fail revocation while the old
				// confirmation in another alias remains on disk.
				if err = idx.SaveProof(domain.Repository{Alias: "removed"}, "manifest", nil); err == nil {
					t.Fatal("expected revocation failure")
				}
				if _, err = idx.Proof(repo, "manifest"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				check(idx.Close())
			case "legacy migration":
				aborted := errors.New("abort after migration")
				check(idx.db.Update(func(tx *bolt.Tx) error {
					_, e := tx.CreateBucket([]byte("proofs"))
					return e
				}))
				if err = idx.db.Update(func(tx *bolt.Tx) error {
					if e := beginProofSession(tx); e != nil {
						return e
					}
					return aborted
				}); !errors.Is(err, aborted) {
					t.Fatal(err)
				}
				check(idx.db.View(func(tx *bolt.Tx) error {
					if tx.Bucket([]byte("proofs")) == nil {
						return errors.New("legacy bucket lost after rollback")
					}
					return nil
				}))
				check(idx.db.Close())
			}
			idx, err = Open(root)
			check(err)
			defer func() { check(idx.Close()) }()
			check(idx.ConfigureProofs(endpoints))
			if _, err = idx.Proof(repo, "manifest"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			check(idx.db.View(func(tx *bolt.Tx) error {
				if tx.Bucket([]byte("proofs")) != nil {
					return errors.New("legacy bucket survived migration")
				}
				return nil
			}))
		})
	}
}

func TestProofExpiryAndBudget(t *testing.T) {
	idx := openIndex(t, t.TempDir())
	repo := domain.Repository{Alias: "corp", Path: "team/app"}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(idx.ConfigureProofs(map[string]string{"corp": "test"}))
	check(idx.SaveProof(repo, "old", []byte("proof")))
	check(idx.db.Update(func(tx *bolt.Tx) error {
		b, k, err := binding(tx, repo, "old")
		if err != nil {
			return err
		}
		raw := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Add(-time.Hour).UnixNano()))
		if err = b.Put(k, append(raw, "proof"...)); err != nil {
			return err
		}
		return recountProofs(tx, time.Now().Add(-2*time.Hour))
	}))
	if _, err := idx.Proof(repo, "old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// An oversized confirmation remains usable online and is never retained.
	check(idx.SaveProof(repo, "large", make([]byte, proofBudget)))
	if _, err := idx.Proof(repo, "large"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	check(idx.db.View(func(tx *bolt.Tx) error {
		if proofUsage(tx) != 0 {
			return errors.New("expired or oversized proof charged to budget")
		}
		return nil
	}))
}

func TestInvalidProofConfigurationKeepsPreviousBindings(t *testing.T) {
	idx := openIndex(t, t.TempDir())
	repo := domain.Repository{Alias: "corp", Path: "team/app"}
	if err := idx.ConfigureProofs(map[string]string{"corp": "test"}); err != nil {
		t.Fatal(err)
	}
	if err := idx.SaveProof(repo, "manifest", []byte("trusted")); err != nil {
		t.Fatal(err)
	}
	if err := idx.ConfigureProofs(map[string]string{"": "invalid"}); !errors.Is(err, bolterrors.ErrBucketNameRequired) {
		t.Fatal(err)
	}
	if value, err := idx.Proof(repo, "manifest"); err != nil || string(value) != "trusted" {
		t.Fatal(string(value), err)
	}
}

func TestFailedProofWriteKeepsPreviousProof(t *testing.T) {
	idx := openIndex(t, t.TempDir())
	repo := domain.Repository{Alias: "corp", Path: "team/app"}
	if err := idx.ConfigureProofs(map[string]string{"corp": "test"}); err != nil {
		t.Fatal(err)
	}
	if err := idx.SaveProof(repo, "manifest", []byte("trusted")); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("x", bolt.MaxKeySize)
	if err := idx.SaveProof(repo, key, []byte("oversized key")); !errors.Is(err, bolterrors.ErrKeyTooLarge) {
		t.Fatal(err)
	}
	if value, err := idx.Proof(repo, "manifest"); err != nil || string(value) != "trusted" {
		t.Fatal(string(value), err)
	}
}

func TestProofsDiscardedAfterDowngrade(t *testing.T) {
	root := t.TempDir()
	repo := domain.Repository{Alias: "corp", Path: "team/app"}
	endpoints := map[string]string{"corp": "test"}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	idx, err := Open(root)
	check(err)
	check(idx.ConfigureProofs(endpoints))
	check(idx.SaveProof(repo, "manifest", []byte("trusted")))
	check(idx.Close())
	// The older binary can update its legacy bucket without touching the
	// newer lifecycle marker. Treat that format as proof of a downgrade.
	db, err := bolt.Open(filepath.Join(root, "metadata.db"), 0600, nil)
	check(err)
	check(db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucket([]byte("proofs"))
		return err
	}))
	check(db.Close())
	idx, err = Open(root)
	check(err)
	defer func() { check(idx.Close()) }()
	check(idx.ConfigureProofs(endpoints))
	if _, err = idx.Proof(repo, "manifest"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
