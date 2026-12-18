package discovery

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
)

type fixture struct {
	snap Snapshot
	err  error
}

func (f fixture) Inventory(context.Context, string) (Snapshot, error) { return f.snap, f.err }

func TestOrdering(t *testing.T) {
	i := New()
	a, b := digest.FromString("a"), digest.FromString("b")
	i.Join("node", "first")
	i.Join("node", "first")
	if <-i.Changes() != "node" {
		t.Fatal("missing initial sync")
	}
	e := Event{Version: 1, Node: "node", Session: "first", Sequence: 3, Digest: a, Removed: true}
	if !i.Apply(e) || i.Apply(e) {
		t.Fatal("duplicate")
	}
	if <-i.Changes() != "node" {
		t.Fatal("missing gap notification")
	}
	e.Sequence = 2
	e.Removed = false
	if i.Apply(e) {
		t.Fatal("late addition")
	}
	e.Digest = b
	if !i.Apply(e) {
		t.Fatal("other digest out of order")
	}
	snap := Snapshot{Node: "node", Session: "first", Sequence: 1, Blobs: map[digest.Digest]int64{a: 1}}
	if err := i.Sync(t.Context(), "node", fixture{snap, nil}); err != nil {
		t.Fatal(err)
	}
	if len(i.Owners(a)) != 0 || len(i.Owners(b)) != 1 {
		t.Fatal("newer events lost")
	}
	snap.Sequence = 4
	if err := i.Sync(t.Context(), "node", fixture{snap, nil}); err != nil {
		t.Fatal(err)
	}
	if len(i.Owners(a)) != 1 || len(i.Owners(b)) != 0 || i.Apply(e) {
		t.Fatal("lost event recovery")
	}
	i.Join("node", "second")
	if len(i.Owners(a)) != 0 || i.Apply(e) {
		t.Fatal("stale session")
	}
	if i.Sync(t.Context(), "node", fixture{snap, nil}) == nil {
		t.Fatal("accepted old snapshot")
	}
	i.Leave("node")
	if i.Apply(Event{}) {
		t.Fatal("malformed event")
	}
	for _, f := range []fixture{{err: context.Canceled}, {}, {snap: Snapshot{Node: "node", Blobs: map[digest.Digest]int64{"bad": 1}}}} {
		if i.Sync(t.Context(), "node", f) == nil {
			t.Fatal("invalid inventory")
		}
	}
}

func BenchmarkSnapshot(b *testing.B) {
	for _, n := range []int{10000, 100000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			i := New()
			i.Join("a", "first")
			snap := Snapshot{Node: "a", Session: "first", Sequence: 1, Blobs: make(map[digest.Digest]int64, n)}
			for k := range n {
				snap.Blobs[digest.FromString(fmt.Sprint(k))] = int64(k)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := i.Sync(b.Context(), "a", fixture{snap, nil}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestInventoryAgeAndMissBelongToMembershipSession(t *testing.T) {
	idx := New()
	const node = "owner"
	idx.Join(node, "first")
	<-idx.Changes()
	d := digest.FromString("initial")
	snap := Snapshot{Node: node, Session: "first", Sequence: 1, Blobs: map[digest.Digest]int64{d: 1}}
	if err := idx.Sync(t.Context(), node, fixture{snap, nil}); err != nil {
		t.Fatal(err)
	}
	if age, missing := idx.InventoryHealth(time.Now().Add(time.Second)); age < time.Second || missing != 0 {
		t.Fatal(age, missing)
	}
	idx.Miss(node, "first", d)
	if len(idx.Owners(d)) != 0 {
		t.Fatal("404 kept owner hint")
	}
	select {
	case got := <-idx.Changes():
		if got != node {
			t.Fatal(got)
		}
	default:
		t.Fatal("missing immediate reconciliation after 404")
	}
	snap.Sequence++
	delete(snap.Blobs, d)
	if err := idx.Sync(t.Context(), node, fixture{snap, nil}); err != nil || len(idx.Owners(d)) != 0 {
		t.Fatal(err, idx.Owners(d))
	}
	idx.Join(node, "second")
	if session, ok := idx.Session(node); !ok || session != "second" {
		t.Fatal(session, ok)
	}
	if age, missing := idx.InventoryHealth(time.Now()); age != 0 || missing != 1 {
		t.Fatal(age, missing)
	}
	idx.Leave(node)
	if _, ok := idx.Session(node); ok {
		t.Fatal("departed session retained")
	}
}
