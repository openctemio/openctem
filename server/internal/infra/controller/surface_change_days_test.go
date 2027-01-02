package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeChangeDays struct {
	due    []shared.ID
	broken shared.ID
	served []shared.ID
}

func (f *fakeChangeDays) ChangeDaysDueForPlatform(context.Context, time.Time) ([]shared.ID, error) {
	return f.due, nil
}

func (f *fakeChangeDays) WriteChangeDays(_ context.Context, id shared.ID, _ time.Time) error {
	f.served = append(f.served, id)
	if id == f.broken {
		return errors.New("statement timeout")
	}
	return nil
}

func TestSurfaceChangeDays_OneFailureDoesNotStopTheOthers(t *testing.T) {
	ids := sortedIDs(3)
	store := &fakeChangeDays{due: ids, broken: ids[0]}
	n, err := NewSurfaceChangeDaysController(store, nil, nil).Reconcile(context.Background())
	if n != 2 || err == nil || !slices.Equal(store.served, ids) {
		t.Errorf("stored %d, error %v, served %v; want 2, the failure reported, all three served", n, err, store.served)
	}
}
