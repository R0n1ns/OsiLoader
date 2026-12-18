package metadata

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"osiServ/internal/domain"
)

const (
	proofs      = "proofs-v2"
	proofState  = "proof-state"
	proofTTL    = 24 * time.Hour
	proofBudget = 64 << 20
)

func deleteBucket(tx *bolt.Tx, name string) error {
	err := tx.DeleteBucket([]byte(name))
	if errors.Is(err, bolterrors.ErrBucketNotFound) {
		return nil
	}
	return err
}

// beginProofSession is part of the opening transaction. Legacy entries lack
// a verified expiry. Unclean sessions may have missed a revocation.
func beginProofSession(tx *bolt.Tx) error {
	state, err := tx.CreateBucketIfNotExists([]byte(proofState))
	if err != nil {
		return err
	}
	legacy := tx.Bucket([]byte("proofs")) != nil
	if err = deleteBucket(tx, "proofs"); err != nil {
		return err
	}
	if legacy || !bytes.Equal(state.Get([]byte("clean")), []byte{1}) {
		if err = deleteBucket(tx, proofs); err != nil {
			return err
		}
		if err = state.Delete([]byte("bytes")); err != nil {
			return err
		}
	}
	if _, err = tx.CreateBucketIfNotExists([]byte(proofs)); err != nil {
		return err
	}
	return state.Delete([]byte("clean"))
}

// ConfigureProofs drops bindings for removed or redirected aliases and expires stale entries.
func (i *Index) ConfigureProofs(endpoints map[string]string) error {
	i.proofMu.Lock()
	defer i.proofMu.Unlock()
	return i.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte(proofs))
		var remove [][]byte
		if err := root.ForEach(func(k, _ []byte) error {
			if endpoint, ok := endpoints[string(k)]; !ok || endpoint != string(root.Bucket(k).Get([]byte("endpoint"))) {
				remove = append(remove, bytes.Clone(k))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range remove {
			if err := root.DeleteBucket(k); err != nil {
				return err
			}
		}
		for alias, endpoint := range endpoints {
			b, err := root.CreateBucketIfNotExists([]byte(alias))
			if err != nil {
				return err
			}
			if err = b.Put([]byte("endpoint"), []byte(endpoint)); err != nil {
				return err
			}
		}
		return recountProofs(tx, time.Now())
	})
}

func binding(tx *bolt.Tx, r domain.Repository, key string) (*bolt.Bucket, []byte, error) {
	b := tx.Bucket([]byte(proofs)).Bucket([]byte(r.Alias))
	if b == nil {
		return nil, nil, os.ErrNotExist
	}
	return b, []byte(r.Path + "\x00" + key), nil
}

func validUntil(raw []byte) time.Time {
	if len(raw) < 8 {
		return time.Time{}
	}
	return time.Unix(0, int64(binary.BigEndian.Uint64(raw[:8])))
}

func recountProofs(tx *bolt.Tx, now time.Time) error {
	root := tx.Bucket([]byte(proofs))
	var used uint64
	if err := root.ForEach(func(alias, _ []byte) error {
		cursor := root.Bucket(alias).Cursor()
		var expired [][]byte
		for k, v := cursor.First(); k != nil; k, v = cursor.Next() {
			if bytes.Equal(k, []byte("endpoint")) {
				continue
			}
			if !validUntil(v).After(now) {
				expired = append(expired, bytes.Clone(k))
				continue
			}
			used += uint64(len(k) + len(v))
		}
		for _, k := range expired {
			if err := root.Bucket(alias).Delete(k); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return setProofUsage(tx, used)
}

func setProofUsage(tx *bolt.Tx, size uint64) error {
	return tx.Bucket([]byte(proofState)).Put([]byte("bytes"), binary.BigEndian.AppendUint64(nil, size))
}

func proofUsage(tx *bolt.Tx) uint64 {
	raw := tx.Bucket([]byte(proofState)).Get([]byte("bytes"))
	if len(raw) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(raw)
}

func (i *Index) Proof(r domain.Repository, key string) ([]byte, error) {
	i.proofMu.RLock()
	defer i.proofMu.RUnlock()
	if i.proofsDisabled {
		return nil, os.ErrNotExist
	}
	var value []byte
	err := i.db.View(func(tx *bolt.Tx) error {
		b, k, err := binding(tx, r, key)
		if err != nil {
			return err
		}
		raw := b.Get(k)
		if !validUntil(raw).After(time.Now()) {
			return os.ErrNotExist
		}
		value = bytes.Clone(raw[8:])
		return nil
	})
	return value, err
}

func (i *Index) SaveProof(r domain.Repository, key string, value []byte) (err error) {
	i.proofMu.Lock()
	defer i.proofMu.Unlock()
	if value == nil {
		defer func() {
			if err != nil {
				i.proofsDisabled = true
			}
		}()
	} else if i.proofsDisabled {
		return nil
	}
	now := time.Now()
	var write bool
	if err = i.db.View(func(tx *bolt.Tx) error {
		b, k, e := binding(tx, r, key)
		if e != nil {
			return e
		}
		raw := b.Get(k)
		if value == nil {
			write = raw != nil
		} else {
			write = !validUntil(raw).After(now.Add(proofTTL/2)) || !bytes.Equal(raw[8:], value)
		}
		return nil
	}); err != nil || !write {
		return err
	}
	return i.db.Update(func(tx *bolt.Tx) error {
		b, k, e := binding(tx, r, key)
		if e != nil {
			return e
		}
		old := b.Get(k)
		used := proofUsage(tx)
		if value != nil && used+uint64(len(k)+len(value)+8) > proofBudget && !now.Before(i.nextProofSweep) {
			if e = recountProofs(tx, now); e != nil {
				return e
			}
			i.nextProofSweep = now.Add(time.Minute)
			old = b.Get(k)
			used = proofUsage(tx)
		}
		if old != nil {
			used -= uint64(len(k) + len(old))
		}
		if value == nil {
			if e = b.Delete(k); e != nil {
				return e
			}
		} else {
			used += uint64(len(k) + len(value) + 8)
			if used > proofBudget {
				return nil
			}
			raw := binary.BigEndian.AppendUint64(nil, uint64(now.Add(proofTTL).UnixNano()))
			if e = b.Put(k, append(raw, value...)); e != nil {
				return e
			}
		}
		return setProofUsage(tx, used)
	})
}
