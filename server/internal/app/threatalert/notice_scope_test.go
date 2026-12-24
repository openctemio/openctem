package threatalert

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// scopedPeople resolves fixed scopes; a person without an entry cannot be
// resolved.
type scopedPeople map[shared.ID]*shared.DataScope

func (m scopedPeople) ForUser(_ context.Context, _, user shared.ID) (*shared.DataScope, error) {
	s, ok := m[user]
	if !ok {
		return nil, errors.New("no scope")
	}
	return s, nil
}

type adminList []shared.ID

func (l adminList) ActiveAdminIDs(context.Context, shared.ID) ([]shared.ID, error) { return l, nil }

// noticeStore answers with the organization's digest (whole) or a limited
// person's (scoped); urgent are the alerts urgent within the limited scope.
type noticeStore struct {
	threatalert.PlannerStore
	whole, scoped threatalert.Digest
	urgent        []*threatalert.Alert
	failing       error
	baselineDue   bool
}

func (s *noticeStore) AffectedAssets(context.Context, shared.ID, string) ([]threatalert.Asset, error) {
	return nil, nil
}

func (s *noticeStore) ImmediateInScope(_ context.Context, _ shared.ID, _ *shared.DataScope, asked []shared.ID) ([]*threatalert.Alert, error) {
	var out []*threatalert.Alert
	for _, a := range s.urgent {
		for _, id := range asked {
			if a.ID == id {
				out = append(out, a)
			}
		}
	}
	return out, s.failing
}

func (s *noticeStore) DigestSummary(_ context.Context, _ shared.ID, _ time.Time, scope *shared.DataScope) (threatalert.Digest, error) {
	if scope != nil {
		return s.scoped, s.failing
	}
	return s.whole, nil
}

func (s *noticeStore) TenantState(_ context.Context, id shared.ID) (threatalert.TenantState, error) {
	return threatalert.TenantState{TenantID: id, BaselineDigestDue: s.baselineDue}, nil
}
func (s *noticeStore) ClearDigest(context.Context, shared.ID) error                   { return nil }
func (s *noticeStore) SaveTenantState(context.Context, threatalert.TenantState) error { return nil }

type captureOutbox struct{ sent []outbox.EnqueueParams }

func (c *captureOutbox) Enqueue(_ context.Context, p outbox.EnqueueParams) error {
	c.sent = append(c.sent, p)
	return nil
}

type noticeRig struct {
	p       *Planner
	store   *noticeStore
	inApp   *capInApp
	channel *captureOutbox
	full    shared.ID // sees every asset
	limited shared.ID // sees some assets
	unknown shared.ID // the scope cannot be resolved
}

func newNoticeRig() *noticeRig {
	r := &noticeRig{store: &noticeStore{}, inApp: &capInApp{}, channel: &captureOutbox{},
		full: shared.NewID(), limited: shared.NewID(), unknown: shared.NewID()}
	r.p = NewPlanner(r.store, nil, logger.NewNop())
	r.p.SetSinks(r.channel, r.inApp, adminList{r.full, r.limited, r.unknown},
		scopedPeople{r.full: nil, r.limited: {UserID: r.limited}}, nil, "https://ctem.example.com")
	SetClockForTest(r.p, func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) })
	return r
}

func (r *noticeRig) digest(t *testing.T) {
	t.Helper()
	org := shared.NewID()
	rs := &runState{touched: map[shared.ID]bool{}, policies: map[shared.ID]*policy{
		org: {active: true, settings: tenant.EmergingThreatSettings{}.Effective(), loc: time.UTC}}}
	_, err := r.p.digest(context.Background(), rs, org)
	require.NoError(t, err)
}

func (r *noticeRig) noticeTo(id shared.ID) *notificationdom.NotificationParams {
	for i := range r.inApp.got {
		if *r.inApp.got[i].AudienceID == id {
			return &r.inApp.got[i]
		}
	}
	return nil
}

func wideAlert() *threatalert.Alert {
	return &threatalert.Alert{TenantID: shared.NewID(), ID: shared.NewID(), VulnID: "CVE-2099-1", Title: "CVE-2099-1 Widget", ETS: 95, Confirmed: 7}
}

// Nothing urgent in the reader's scope: no notice, and a scope that cannot be
// resolved gives none either. The full scope and the channel get theirs.
func TestUrgentNoticeOnlyWhenUrgentInScope(t *testing.T) {
	r := newNoticeRig()
	r.p.sendImmediate(context.Background(), &policy{}, wideAlert())
	assert.Nil(t, r.noticeTo(r.limited))
	assert.Nil(t, r.noticeTo(r.unknown))
	require.NotNil(t, r.noticeTo(r.full))
	assert.Equal(t, "[Urgent] CVE-2099-1 Widget", r.noticeTo(r.full).Title)
	assert.Contains(t, r.noticeTo(r.full).Body, "7 hosts confirmed")
	assert.Len(t, r.channel.sent, 1)
}

// A person who sees some of the hosts is told, with the facts of those hosts.
func TestUrgentNoticeWithTheFactsInScope(t *testing.T) {
	r, a := newNoticeRig(), wideAlert()
	r.store.urgent = []*threatalert.Alert{{ID: a.ID, VulnID: a.VulnID, Title: "CVE-2099-1 Gadget", ETS: 72, Confirmed: 1}}
	r.p.sendImmediate(context.Background(), &policy{}, a)
	n := r.noticeTo(r.limited)
	require.NotNil(t, n)
	assert.Equal(t, "[Urgent] CVE-2099-1 Gadget", n.Title)
	assert.Contains(t, n.Body, "1 host confirmed")
	assert.Equal(t, "CVE-2099-1 Gadget", n.Message.Params["title"])
	assert.Equal(t, 1, nested(t, n.Message, "hosts").Params["total"])
	assert.Contains(t, r.noticeTo(r.full).Body, "7 hosts confirmed")
}

// The summary of several urgent alerts lists and counts those in scope.
func TestSummaryNoticeFollowsTheReadersScope(t *testing.T) {
	for _, quiet := range []bool{true, false} {
		r, a := newNoticeRig(), wideAlert()
		all := []*threatalert.Alert{a, {ID: shared.NewID(), VulnID: "CVE-2099-2"}, {ID: shared.NewID(), VulnID: "CVE-2099-3"}}
		r.p.sendSummary(context.Background(), &policy{}, a.TenantID, all, quiet)
		assert.Nil(t, r.noticeTo(r.limited))
		assert.Nil(t, r.noticeTo(r.unknown))
		require.NotNil(t, r.noticeTo(r.full))
		assert.Equal(t, 3, r.noticeTo(r.full).Message.Params["count"])

		r.inApp.got = nil
		r.store.urgent = []*threatalert.Alert{{ID: a.ID, VulnID: a.VulnID, ETS: 72, Confirmed: 1}}
		r.p.sendSummary(context.Background(), &policy{}, a.TenantID, all, quiet)
		n := r.noticeTo(r.limited)
		require.NotNil(t, n)
		assert.Equal(t, 1, n.Message.Params["count"])
		assert.Equal(t, "CVE-2099-1 (score 72, 1 host confirmed)", n.Body)
		assert.Equal(t, 3, r.noticeTo(r.full).Message.Params["count"])
	}
}

func TestDigestNoticeFollowsTheReadersScope(t *testing.T) {
	r := newNoticeRig()
	r.store.whole = threatalert.Digest{Immediate: 3, Digest: 2}
	r.digest(t)
	assert.Nil(t, r.noticeTo(r.limited), "nothing changed in the limited scope")
	assert.Nil(t, r.noticeTo(r.unknown))
	require.NotNil(t, r.noticeTo(r.full))
	assert.Contains(t, r.noticeTo(r.full).Title, "3 urgent, 2 new to review")
	assert.Len(t, r.channel.sent, 1)

	r = newNoticeRig()
	r.store.whole, r.store.scoped = threatalert.Digest{Immediate: 3}, threatalert.Digest{Digest: 1}
	r.digest(t)
	require.NotNil(t, r.noticeTo(r.limited))
	assert.Contains(t, r.noticeTo(r.limited).Title, "0 urgent, 1 new to review")

	// The first digest names what is exploited: in scope, or nothing.
	for exploited, want := range map[int]bool{0: false, 2: true} {
		r = newNoticeRig()
		r.store.baselineDue = true
		r.store.whole, r.store.scoped = threatalert.Digest{Exploited: 9}, threatalert.Digest{Exploited: exploited}
		r.digest(t)
		require.Equal(t, 9, r.noticeTo(r.full).Message.Params["count"])
		n := r.noticeTo(r.limited)
		require.Equal(t, want, n != nil)
		if want {
			assert.Equal(t, exploited, n.Message.Params["count"])
		}
	}
}

// Facts that cannot be read give no notice, not the organization's facts.
func TestNoNoticeWhenTheFactsInScopeCannotBeRead(t *testing.T) {
	r := newNoticeRig()
	r.store.failing = errors.New("read failed")
	r.p.sendImmediate(context.Background(), &policy{}, wideAlert())
	r.store.whole = threatalert.Digest{Immediate: 3}
	r.digest(t)
	assert.Nil(t, r.noticeTo(r.limited))
	assert.Len(t, r.inApp.got, 2, "both notices of the full scope")
}
