package inventory

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestRefreshSkipsRepeatWhenNewerSnapshotLandedWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		manager := &refreshTestManager{adomCalls: &calls, deviceDelay: time.Second}
		store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
		first := make(chan Snapshot, 1)
		go func() { first <- store.Refresh(t.Context()) }()
		synctest.Wait() // The first refresh is waiting for its device list.
		second := store.Refresh(t.Context())
		snapshot := <-first
		if calls.Load() != 1 {
			t.Fatalf("ListADOMs calls = %d, want 1 (queued refresh reused the fresh snapshot)", calls.Load())
		}
		if !second.GeneratedAt.Equal(snapshot.GeneratedAt) || len(second.ADOMs) != 1 {
			t.Fatalf("queued refresh = %#v, want the snapshot published by the running refresh", second)
		}
		third := store.Refresh(t.Context())
		if calls.Load() != 2 || third.GeneratedAt.Before(snapshot.GeneratedAt) {
			t.Fatalf("a later refresh must run again: calls=%d", calls.Load())
		}
	})
}
