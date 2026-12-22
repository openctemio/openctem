package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type attentionCount struct {
	Count  int64 `json:"count"`
	Capped bool  `json:"capped"`
}

type attentionSummary struct {
	ValidatePrimary   attentionCount  `json:"validate_primary"`
	DecideMonitoring  attentionCount  `json:"decide_monitoring"`
	Unscanned         attentionCount  `json:"unscanned"`
	NoOwner           attentionCount  `json:"no_owner"`
	Context           attentionCount  `json:"context"`
	MissingDetails    attentionCount  `json:"missing_details"`
	MissingLink       attentionCount  `json:"missing_link"`
	OwnerNotConfirmed attentionCount  `json:"owner_not_confirmed"`
	NotSeenLately     attentionCount  `json:"not_seen_lately"`
	Relationships     *attentionCount `json:"relationships"`
	Duplicates        *attentionCount `json:"duplicates"`
}

func (s attentionSummary) byID(id string) int64 {
	return map[string]int64{
		"validate_primary": s.ValidatePrimary.Count, "decide_monitoring": s.DecideMonitoring.Count,
		"unscanned": s.Unscanned.Count, "no_owner": s.NoOwner.Count, "context": s.Context.Count,
		"missing_details": s.MissingDetails.Count, "missing_link": s.MissingLink.Count,
		"owner_not_confirmed": s.OwnerNotConfirmed.Count,
	}[id]
}

func (h *dsHarness) attention(user shared.ID, admin bool) (int, attentionSummary) {
	h.t.Helper()
	status, body := h.do(user, admin, http.MethodGet, "/api/v1/assets/attention/summary", nil)
	var out attentionSummary
	if status == http.StatusOK {
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			h.t.Fatalf("decode %q: %v", body, err)
		}
	}
	return status, out
}

// listTotal is the total GET /assets answers for a reason's params as the
// caller: what the summary must equal.
func (h *dsHarness) listTotal(user shared.ID, admin bool, params string) int64 {
	h.t.Helper()
	q, err := url.ParseQuery(params)
	if err != nil {
		h.t.Fatal(err)
	}
	q.Set("per_page", "1")
	status, body := h.do(user, admin, http.MethodGet, "/api/v1/assets?"+q.Encode(), nil)
	if status != http.StatusOK {
		h.t.Fatalf("GET /assets?%s = %d (%.300s)", q.Encode(), status, body)
	}
	var out struct {
		Total int64 `json:"total"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		h.t.Fatal(err)
	}
	return out.Total
}

// Every figure is the list's own total for the reader; a scoped member counts
// only what they can see; another organization's assets never count.
func TestAttentionSummary_EqualsListsScopedAndTenantIsolated(t *testing.T) {
	h := newDSHarness(t)
	r := h.seedSubresources()
	tenant := h.tenant.String()
	// An asset with its criticality not set (so "context" has work) that only
	// the tenant-wide readers see.
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'dsc-c1.example.com', 'domain', 'public', 'none')`,
		shared.NewID().String(), tenant)
	// Another organization with assets that match every reason: none may count.
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "ds-other-"+other)
	h.t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	for i := 0; i < 3; i++ {
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'none')`,
			shared.NewID().String(), other, "other-"+string(rune('a'+i))+".example.com")
	}
	_ = r

	cases := []struct {
		name  string
		user  shared.ID
		admin bool
		// expected no_owner, context, relationships, duplicates
		noOwner, context, rel, dup int64
	}{
		{"owner (whole tenant)", h.owner, true, 4, 1, 2, 2},
		{"member with full data access", h.memberFull, false, 4, 1, 2, 2},
		{"scoped member (A1, A2)", h.memberA, false, 2, 0, 1, 1},
		{"member with no scope", h.memberStrict, false, 0, 0, 0, 0},
	}
	for _, c := range cases {
		status, got := h.attention(c.user, c.admin)
		if status != http.StatusOK {
			t.Fatalf("%s: summary = %d", c.name, status)
		}
		if got.NoOwner.Count != c.noOwner || got.Context.Count != c.context {
			t.Errorf("%s: no_owner=%d context=%d, want %d and %d", c.name, got.NoOwner.Count, got.Context.Count, c.noOwner, c.context)
		}
		if got.Relationships == nil || got.Relationships.Count != c.rel || got.Duplicates == nil || got.Duplicates.Count != c.dup {
			t.Errorf("%s: relationships=%+v duplicates=%+v, want %d and %d", c.name, got.Relationships, got.Duplicates, c.rel, c.dup)
		}
		// No drift: each asset reason equals the list's total for its params.
		for _, reason := range assetlist.AttentionReasons {
			if want := h.listTotal(c.user, c.admin, reason.Params); got.byID(reason.ID) != want {
				t.Errorf("%s: %s = %d, the list says %d", c.name, reason.ID, got.byID(reason.ID), want)
			}
		}
	}
}

func TestAttentionSummary_NeedsAssetsRead(t *testing.T) {
	h := newDSHarness(t)
	status, body := h.doWithPerms(h.memberA, []string{"dashboard:read"}, http.MethodGet, "/api/v1/assets/attention/summary", nil)
	if status != http.StatusForbidden {
		t.Errorf("without assets:read = %d, want 403 (%.200s)", status, body)
	}
}
