package metadata

import (
	"bytes"
	"errors"
	"os"

	bolt "go.etcd.io/bbolt"
	"osiServ/internal/domain"
)

const proofs = "proofs"

// ConfigureProofs drops all bindings for removed or redirected aliases,
// including when a previously removed endpoint is configured again.
func (i *Index) ConfigureProofs(endpoints map[string]string) error {
	return i.db.Update(func(tx *bolt.Tx) error {
		root, err := tx.CreateBucketIfNotExists([]byte(proofs))
		if err != nil {
			return err
		}
		var remove [][]byte
		if err = root.ForEach(func(k, _ []byte) error {
			if u, ok := endpoints[string(k)]; !ok || u != string(root.Bucket(k).Get([]byte("endpoint"))) {
				remove = append(remove, bytes.Clone(k))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range remove {
			if err = root.DeleteBucket(k); err != nil {
				return err
			}
		}
		for alias, u := range endpoints {
			b, e := root.CreateBucketIfNotExists([]byte(alias))
			if e != nil {
				return e
			}
			if e = b.Put([]byte("endpoint"), []byte(u)); e != nil {
				return e
			}
		}
		return nil
	})
}

func binding(tx *bolt.Tx, r domain.Repository, key string) (*bolt.Bucket, []byte, error) {
	root := tx.Bucket([]byte(proofs))
	if root == nil || root.Bucket([]byte(r.Alias)) == nil {
		return nil, nil, os.ErrNotExist
	}
	return root.Bucket([]byte(r.Alias)), []byte(r.Path + "\x00" + key), nil
}

func (i *Index) Proof(r domain.Repository, key string) ([]byte, error) {
	if i.proofsDisabled.Load() {
		return nil, os.ErrNotExist
	}
	var value []byte
	err := i.db.View(func(tx *bolt.Tx) error {
		b, k, err := binding(tx, r, key)
		if err != nil {
			return err
		}
		value = bytes.Clone(b.Get(k))
		if value == nil {
			return os.ErrNotExist
		}
		return nil
	})
	return value, err
}

func (i *Index) SaveProof(r domain.Repository, key string, value []byte) (result error) {
	// A failed revocation makes the entire offline cache unsafe until restart.
	if value == nil {
		defer func() {
			if result != nil {
				i.proofsDisabled.Store(true)
			}
		}()
	}
	if old, err := i.Proof(r, key); err == nil && bytes.Equal(old, value) {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return i.db.Update(func(tx *bolt.Tx) error {
		b, k, err := binding(tx, r, key)
		if err != nil {
			return err
		}
		if value == nil {
			return b.Delete(k)
		}
		return b.Put(k, value)
	})
}
