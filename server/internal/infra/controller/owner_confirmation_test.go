package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
)

type fakeOwnerStore struct {
	tenants []ownerconfirm.TenantPolicy
	runs    map[string]ownerconfirm.Run
	fail    string
	ran     []string
	owners  map[string][]ownerconfirm.OwnerAssets
}

func (f *fakeOwnerStore) DueTenants(context.Context, int) ([]ownerconfirm.TenantPolicy, error) {
	return f.tenants, nil
}

func (f *fakeOwnerStore) Run(_ context.Context, t string, _, limit int) (ownerconfirm.Run, error) {
	f.ran = append(f.ran, t)
	if t == f.fail {
		return ownerconfirm.Run{}, errors.New("boom")
	}
	if limit != ownerconfirm.BatchSize {
		return ownerconfirm.Run{}, errors.New("batch size not applied")
	}
	return f.runs[t], nil
}

func (f *fakeOwnerStore) OwnerAssets(_ context.Context, t string, ids []string) ([]ownerconfirm.OwnerAssets, error) {
	return f.owners[t], nil
}

type fakeOwnerNotifier struct {
	got []notificationdom.NotificationParams
}

func (f *fakeOwnerNotifier) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	f.got = append(f.got, p)
	return nil
}

const (
	ownerTenantA = "0198c1a0-0000-7000-8000-00000000000a"
	ownerTenantB = "0198c1a0-0000-7000-8000-00000000000b"
	ownerUser1   = "0198c1a0-0000-7000-8000-000000000001"
)

// Each due tenant runs once; a failure does not stop the next; a skipped
// tenant sends nothing; every notice names assets and leads to the queue.
func TestOwnerConfirmationController_RunsAndNotifies(t *testing.T) {
	s := &fakeOwnerStore{
		tenants: []ownerconfirm.TenantPolicy{{ID: "bad", IntervalDays: 90}, {ID: ownerTenantA, IntervalDays: 180}, {ID: ownerTenantB}},
		fail:    "bad",
		runs: map[string]ownerconfirm.Run{
			ownerTenantA: {Asked: []string{"a1", "a2"}, Reminded: []string{"a3"}},
			ownerTenantB: {Skipped: true, Asked: []string{"never"}},
		},
		owners: map[string][]ownerconfirm.OwnerAssets{
			ownerTenantA: {{UserID: ownerUser1, Names: []string{"shop.example.com", "api.example.com"}, Total: 2}},
		},
	}
	n := &fakeOwnerNotifier{}
	c := NewOwnerConfirmationController(s, n, 0, nil)
	got, err := c.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 || len(s.ran) != 3 {
		t.Errorf("asked %d, ran %v", got, s.ran)
	}
	if len(n.got) != 2 {
		t.Fatalf("notices %d, want 2 (asked + reminder for the one owner)", len(n.got))
	}
	for _, p := range n.got {
		if p.NotificationType != notificationdom.TypeOwnerConfirmation || p.URL != ownerconfirm.QueueURL ||
			p.Audience != notificationdom.AudienceUser || p.AudienceID == nil || p.TenantID.String() != ownerTenantA {
			t.Errorf("bad notice %+v", p)
		}
	}
	if n.got[1].Title[:9] != "Reminder:" {
		t.Errorf("second notice should be the reminder: %q", n.got[1].Title)
	}
}

func TestOwnerConfirmationController_NilNotifierStillRuns(t *testing.T) {
	s := &fakeOwnerStore{tenants: []ownerconfirm.TenantPolicy{{ID: ownerTenantA}},
		runs: map[string]ownerconfirm.Run{ownerTenantA: {Asked: []string{"a1"}}}}
	c := NewOwnerConfirmationController(s, nil, time.Minute, nil)
	if n, err := c.Reconcile(context.Background()); err != nil || n != 1 {
		t.Errorf("%d %v", n, err)
	}
	if c.Name() != "owner-confirmation" || c.Interval() != time.Minute {
		t.Error("name/interval")
	}
}
