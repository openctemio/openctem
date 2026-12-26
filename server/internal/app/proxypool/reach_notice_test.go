package proxypool

import (
	"context"
	"errors"
	"testing"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	pooldom "github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type reachStore struct {
	due     []pooldom.UnansweredPool
	editors map[shared.ID][]shared.ID
}

func (r *reachStore) ClaimUnansweredPools(context.Context, int) ([]pooldom.UnansweredPool, error) {
	out := r.due
	r.due = nil
	return out, nil
}

func (r *reachStore) PoolEditors(_ context.Context, tenantID shared.ID) ([]shared.ID, error) {
	if ids, ok := r.editors[tenantID]; ok {
		return ids, nil
	}
	return nil, errors.New("unreadable")
}

type reachInApp struct {
	got []notificationdom.NotificationParams
}

func (n *reachInApp) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	n.got = append(n.got, p)
	return nil
}

// One organization that cannot be read does not hold back the others.
func TestNotifyUnanswered(t *testing.T) {
	a, broken, u1, u2, pool := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	store := &reachStore{
		due: []pooldom.UnansweredPool{{TenantID: broken, ID: shared.NewID(), Name: "x", Sensors: 1},
			{TenantID: a, ID: pool, Name: "Segment A", Sensors: 2}},
		editors: map[shared.ID][]shared.ID{a: {u1, u2}},
	}
	inApp := &reachInApp{}
	svc := NewService(nil, nil, nil, logger.NewNop())
	if n, err := svc.NotifyUnanswered(context.Background(), 10); n != 0 || err != nil {
		t.Fatalf("not wired: %d %v", n, err)
	}
	svc.EnableReachNotices(store, inApp)
	n, err := svc.NotifyUnanswered(context.Background(), 10)
	if err != nil || n != 1 || len(inApp.got) != 2 {
		t.Fatalf("pools %d, notices %d, err %v", n, len(inApp.got), err)
	}
	for i, want := range []shared.ID{u1, u2} {
		p := inApp.got[i]
		if p.TenantID != a || p.Audience != notificationdom.AudienceUser || p.AudienceID == nil || *p.AudienceID != want ||
			p.ResourceID == nil || *p.ResourceID != pool || p.URL != "/settings/scanning/proxies" {
			t.Fatalf("notice %d = %+v", i, p)
		}
		if p.Message == nil || p.Message.Code != "sensor.proxy_reach" || p.Message.Params["pool"] != "Segment A" || p.Message.Params["count"] != 2 {
			t.Fatalf("message = %+v", p.Message)
		}
	}
}
