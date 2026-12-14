// Package metadata owns the node's persistent inventory. A blob record
// describes local bytes, never permission to read them.
package metadata

import (
	"cmp"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/opencontainers/go-digest"
	bolt "go.etcd.io/bbolt"
	"osiServ/internal/domain"
)

const blobs = "blobs"

type Index struct {
	db             *bolt.DB
	proofsDisabled atomic.Bool
}

func Open(root string) (*Index, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(root, "metadata.db"), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(blobs))
		return err
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return &Index{db: db}, nil
}

func (i *Index) Close() error { return i.db.Close() }

type Blob struct {
	Size     int64
	Created  time.Time
	Accessed time.Time
}

// Three big-endian int64 fields: size in bytes and two Unix nanosecond timestamps.
func decode(raw []byte) (Blob, error) {
	if raw == nil {
		return Blob{}, os.ErrNotExist
	}
	if len(raw) != 24 {
		return Blob{}, errors.New("invalid blob metadata")
	}
	return Blob{int64(binary.BigEndian.Uint64(raw)), time.Unix(0, int64(binary.BigEndian.Uint64(raw[8:]))), time.Unix(0, int64(binary.BigEndian.Uint64(raw[16:])))}, nil
}

func (i *Index) Lookup(d digest.Digest) (Blob, error) {
	var b Blob
	err := i.db.View(func(tx *bolt.Tx) error {
		var err error
		b, err = decode(tx.Bucket([]byte(blobs)).Get([]byte(d)))
		return err
	})
	return b, err
}

func record(b *bolt.Bucket, d digest.Digest, size int64, touch bool) error {
	if _, err := domain.ParseDigest(d.String()); err != nil {
		return err
	}
	if size < 0 {
		return errors.New("negative blob size")
	}
	key := []byte(d)
	now := time.Now().UnixNano()
	created, accessed := now, now
	if prev, err := decode(b.Get(key)); err == nil {
		created = prev.Created.UnixNano()
		if !touch {
			if prev.Size == size {
				return nil
			}
			accessed = prev.Accessed.UnixNano()
		}
	}
	raw := binary.BigEndian.AppendUint64(nil, uint64(size))
	raw = binary.BigEndian.AppendUint64(raw, uint64(created))
	raw = binary.BigEndian.AppendUint64(raw, uint64(accessed))
	return b.Put(key, raw)
}

func (i *Index) Record(d digest.Digest, size int64) error {
	return i.db.Update(func(tx *bolt.Tx) error { return record(tx.Bucket([]byte(blobs)), d, size, true) })
}

func (i *Index) Oldest() ([]digest.Digest, error) {
	keys := make([]digest.Digest, 0)
	times := make(map[digest.Digest]time.Time)
	err := i.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(blobs)).ForEach(func(k, v []byte) error {
			b, e := decode(v)
			if e != nil {
				return e
			}
			d := digest.Digest(k)
			times[d] = b.Accessed
			keys = append(keys, d)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(keys, func(a, b digest.Digest) int {
		if n := times[a].Compare(times[b]); n != 0 {
			return n
		}
		return cmp.Compare(a, b)
	})
	return keys, nil
}

func (i *Index) Forget(d digest.Digest) error {
	return i.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(blobs)).Delete([]byte(d)) })
}

// Reconcile commits the entire verified snapshot or leaves the old one intact.
func (i *Index) Reconcile(inv map[digest.Digest]int64) error {
	return i.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(blobs))
		var stale []digest.Digest
		err := b.ForEach(func(k, _ []byte) error {
			d := digest.Digest(k)
			if _, ok := inv[d]; !ok {
				stale = append(stale, d)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, d := range stale {
			if err := b.Delete([]byte(d)); err != nil {
				return err
			}
		}
		for d, n := range inv {
			if err := record(b, d, n, false); err != nil {
				return err
			}
		}
		return nil
	})
}
