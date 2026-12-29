package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/entitlement"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// limitsMemRepo holds operator limits for one organization.
type limitsMemRepo struct {
	lims []limits.Limit
}

func (m *limitsMemRepo) GetSelfServiceDefaults(context.Context) (limits.Limits, int, error) {
	return nil, 0, shared.ErrNotFound
}
func (m *limitsMemRepo) SaveSelfServiceDefaults(context.Context, limits.Limits, int, *shared.ID, time.Time) (int, error) {
	return 1, nil
}
func (m *limitsMemRepo) ListLimits(_ context.Context, t shared.ID, o limits.Origin) ([]limits.Limit, error) {
	out := []limits.Limit{}
	for _, l := range m.lims {
		if l.TenantID == t && l.Origin == o {
			out = append(out, l)
		}
	}
	return out, nil
}
func (m *limitsMemRepo) SetLimit(_ context.Context, l limits.Limit) error {
	m.lims = []limits.Limit{l}
	return nil
}
func (m *limitsMemRepo) DeleteLimit(context.Context, shared.ID, limits.Key, limits.Origin, time.Time) error {
	return nil
}
func (m *limitsMemRepo) ListWithoutPrevious(_ context.Context, at time.Time, _ int) ([]limits.WithoutPrevious, int, error) {
	out := []limits.WithoutPrevious{}
	for _, l := range m.lims {
		if l.PreviousUnknown {
			out = append(out, limits.WithoutPrevious{TenantID: l.TenantID, TenantName: "Example", Key: l.Key, Limit: l.Value,
				ExpiresAt: *l.ExpiresAt, Ended: !at.Before(*l.ExpiresAt)})
		}
	}
	return out, len(out), nil
}
func (m *limitsMemRepo) ListDenies(context.Context, shared.ID, limits.Origin) ([]limits.FeatureDeny, error) {
	return nil, nil
}
func (m *limitsMemRepo) SetDeny(context.Context, limits.FeatureDeny) error { return nil }
func (m *limitsMemRepo) DeleteDeny(context.Context, shared.ID, string, limits.Origin) error {
	return nil
}
func (m *limitsMemRepo) ReplaceOrigin(context.Context, shared.ID, limits.Origin, []limits.Limit, []limits.FeatureDeny) error {
	return nil
}
func (m *limitsMemRepo) Usage(context.Context, shared.ID, bool) (map[limits.Key]int, error) {
	return map[limits.Key]int{limits.Seats: 7}, nil
}
func (m *limitsMemRepo) CountOwnedTenants(context.Context, shared.ID) (int, error) { return 0, nil }
func (m *limitsMemRepo) ListGrace(context.Context, shared.ID) (map[string]time.Time, error) {
	return nil, nil
}
func (m *limitsMemRepo) StartGrace(context.Context, shared.ID, []string, time.Time) error { return nil }
func (m *limitsMemRepo) EndGrace(context.Context, shared.ID, []string) error              { return nil }

func ownLimits(t *testing.T, h *LimitsHandler, tenant shared.ID) (int, OrganizationLimitsResponse, string) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/organization/limits", nil)
	r = r.WithContext(context.WithValue(r.Context(), middleware.TenantIDKey, tenant.String()))
	rec := httptest.NewRecorder()
	h.GetOwnLimits(rec, r)
	var resp OrganizationLimitsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Code, resp, rec.Body.String()
}

// The organization's own view: nothing applies by default (no list, no
// link); when a limit applies it lists only that limit, never the
// operator's note, and the account page link when one is configured.
func TestGetOwnLimits(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	repo := &limitsMemRepo{lims: []limits.Limit{{TenantID: a, Key: limits.Seats, Value: 5, Origin: limits.OriginOperator, Reason: "internal note: unpaid invoice"}}}
	h := NewLimitsHandler(entitlement.NewService(repo, nil, nil), nil, logger.NewNop())
	h.SetAccountPortalURL("https://account.example.com")

	code, resp, _ := ownLimits(t, h, b)
	if code != http.StatusOK || resp.Applies || len(resp.Limits) != 0 || len(resp.Denied) != 0 || resp.AccountPortalURL != "" {
		t.Fatalf("nothing applies to b: %d %+v", code, resp)
	}
	code, resp, raw := ownLimits(t, h, a)
	if code != http.StatusOK || !resp.Applies || !resp.OverLimit || len(resp.Limits) != 1 || resp.Limits[0].Key != limits.Seats ||
		resp.Limits[0].Used != 7 || resp.AccountPortalURL != "https://account.example.com" {
		t.Fatalf("a: %d %+v", code, resp)
	}
	if strings.Contains(raw, "unpaid") || strings.Contains(raw, "origin") || strings.Contains(raw, `"plan"`) {
		t.Fatalf("operator notes must not reach the organization: %s", raw)
	}
}

func TestWriteLimitError(t *testing.T) {
	rec := httptest.NewRecorder()
	if !WriteLimitError(rec, &limits.ErrLimitReached{Key: limits.Seats, Limit: 5, Used: 5}) {
		t.Fatal("not handled")
	}
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "LIMIT_REACHED") || strings.Contains(strings.ToLower(rec.Body.String()), "plan") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if WriteLimitError(httptest.NewRecorder(), errors.New("other")) {
		t.Fatal("other errors are not limit errors")
	}
}

// What follows a temporary limit reaches the organization and the
// administrators; one stored before that was kept says that it is not known.
func TestLimits_ReturnTheValueAfter(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	until, past := time.Now().UTC().Add(24*time.Hour).Truncate(time.Second), time.Now().UTC().Add(-time.Hour)
	repo := &limitsMemRepo{lims: []limits.Limit{
		{TenantID: a, Key: limits.Assets, Value: 10000, Origin: limits.OriginOperator, Reason: "raised for a test", ExpiresAt: &until,
			Previous: &limits.Previous{Value: 5000, Reason: "contract"}},
		{TenantID: a, Key: limits.Seats, Value: 9, Origin: limits.OriginOperator, Reason: "raised", ExpiresAt: &until, PreviousUnknown: true},
		{TenantID: b, Key: limits.Assets, Value: 10000, Origin: limits.OriginOperator, Reason: "raised", ExpiresAt: &past,
			Previous: &limits.Previous{Value: 5000, Reason: "contract"}},
	}}
	h := NewLimitsHandler(entitlement.NewService(repo, nil, nil), nil, logger.NewNop())

	_, own, raw := ownLimits(t, h, a)
	if len(own.Limits) != 2 {
		t.Fatalf("own limits: %+v", own)
	}
	for _, l := range own.Limits {
		if l.ExpiresAt == nil || !l.ExpiresAt.Equal(until) {
			t.Errorf("%s: end date %v", l.Key, l.ExpiresAt)
		}
		if known := l.Key == limits.Assets; known != (l.LimitAfter != nil) || known && *l.LimitAfter != 5000 {
			t.Errorf("%s: limit after %v", l.Key, l.LimitAfter)
		}
	}
	if strings.Contains(raw, "contract") || strings.Contains(raw, "raised") {
		t.Errorf("a reason reached the organization: %s", raw)
	}
	_, ended, _ := ownLimits(t, h, b)
	if len(ended.Limits) != 1 || ended.Limits[0].Limit != 5000 || ended.Limits[0].ExpiresAt != nil || ended.Limits[0].LimitAfter != nil {
		t.Errorf("ended: %+v", ended.Limits)
	}

	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.SetPathValue(middleware.AdminTenantParam, a.String())
	h.GetTenantLimits(rec, r)
	var adm AdminLimitsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &adm); err != nil {
		t.Fatal(err)
	}
	for _, e := range adm.Limits {
		if e.LimitAfterUnknown != (e.Key == limits.Seats) {
			t.Errorf("%s: not known = %v", e.Key, e.LimitAfterUnknown)
		}
	}

	rec = httptest.NewRecorder()
	h.ListLimitsWithoutPrevious(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	var list LimitsWithoutPreviousResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.Total != 1 || list.Limits[0].Key != limits.Seats || list.Limits[0].Ended {
		t.Errorf("to settle: %d %s", rec.Code, rec.Body)
	}
}

func TestSetTenantLimit_After(t *testing.T) {
	op, err := admin.NewAdminUser("ops@example.test", "Ops", admin.AdminRoleOpsAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"value":100,"reason":"pilot","expires_at":"` + until + `","limit_after":50}`, http.StatusOK},
		{`{"value":100,"reason":"pilot","expires_at":"` + until + `","limit_after":-1}`, http.StatusOK},
		{`{"value":100,"reason":"pilot","expires_at":"` + until + `","limit_after":-2}`, http.StatusBadRequest},
		{`{"value":100,"reason":"pilot","limit_after":50}`, http.StatusBadRequest},
	} {
		h := NewLimitsHandler(entitlement.NewService(&limitsMemRepo{}, nil, nil), nil, logger.NewNop())
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/", strings.NewReader(c.body))
		r.SetPathValue(middleware.AdminTenantParam, shared.NewID().String())
		r.SetPathValue("key", "assets")
		r = r.WithContext(context.WithValue(r.Context(), middleware.AdminUserKey, op))
		rec := httptest.NewRecorder()
		h.SetTenantLimit(rec, r)
		if rec.Code != c.code {
			t.Errorf("%s: %d %s", c.body, rec.Code, rec.Body)
		}
		if c.code == http.StatusOK && !strings.Contains(rec.Body.String(), `"limit_after":`) {
			t.Errorf("no limit_after in %s", rec.Body)
		}
	}
}
