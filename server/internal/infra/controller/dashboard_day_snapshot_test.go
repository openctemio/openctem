package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeDayStore struct {
	due    []shared.ID
	broken shared.ID
	cost   time.Duration
	clock  time.Time
	served []shared.ID
	at     []time.Time
}

func (f *fakeDayStore) DaySnapshotsDueForPlatform(context.Context, time.Time) ([]shared.ID, error) {
	return f.due, nil
}

func (f *fakeDayStore) WriteDaySnapshot(_ context.Context, id shared.ID, at time.Time) (int, error) {
	f.served, f.at = append(f.served, id), append(f.at, at)
	f.clock = f.clock.Add(f.cost)
	if id == f.broken {
		return 0, errors.New("statement timeout")
	}
	return 15, nil
}

func TestDashboardDaySnapshot_OneFailureDoesNotStopTheOthers(t *testing.T) {
	ids := sortedIDs(3)
	store := &fakeDayStore{due: ids, broken: ids[0]}
	n, err := NewDashboardDaySnapshotController(store, nil).Reconcile(context.Background())
	if n != 2 || err == nil || !slices.Equal(store.served, ids) {
		t.Errorf("stored %d, error %v, served %v; want 2, the failure reported, all three served", n, err, store.served)
	}
}

// A tick that runs out of time goes on with the next organization, not with
// the slow first ones again, and each is stored under the time it is counted.
func TestDashboardDaySnapshot_SlowOnesDoNotStarveTheRest(t *testing.T) {
	ids := append(slices.Clone(sortedIDs(3)), shared.MustIDFromString("00000000-0000-0000-0000-00000000000d"))
	store := &fakeDayStore{due: ids, cost: 4 * time.Minute, clock: time.Date(2026, 12, 31, 23, 55, 0, 0, time.UTC)}
	c := NewDashboardDaySnapshotController(store, nil)
	c.now = func() time.Time { return store.clock }
	for range 2 {
		if _, err := c.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(store.served, ids) {
		t.Errorf("served %v, want each of %v once", store.served, ids)
	}
	if store.at[0].Day() != 31 || store.at[2].Day() != 1 {
		t.Errorf("counted at %v: after midnight it is the next day", store.at)
	}
}
