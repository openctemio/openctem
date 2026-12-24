package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
)

// An exception closes a finding only when it was approved by as many people
// as that finding needs today. A second person approves the approved
// exception again through the same call; what waited is then closed.

type shortRuleOut struct {
	ruleOut
	NeedsTier  string `json:"needs_tier"`
	Waiting    *int   `json:"waiting_findings"`
	BelowLevel bool   `json:"below_level"`
	Applied    int    `json:"applied_findings"`
}

func (h *rulePolicyHarness) shortRule(u policyUser, id string) shortRuleOut {
	h.t.Helper()
	var out shortRuleOut
	if err := json.Unmarshal([]byte(h.expect(u, http.MethodGet, "/api/v1/suppressions/"+id, "", http.StatusOK)), &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *rulePolicyHarness) raise(u policyUser, id string, want int) (shortRuleOut, string) {
	h.t.Helper()
	cur := h.getRule(u, id)
	resp := h.expect(u, http.MethodPost, "/api/v1/suppressions/"+id+"/approve", `{"reviewed_updated_at":"`+cur.UpdatedAt+`"}`, want)
	var out shortRuleOut
	if want == http.StatusOK {
		_ = json.Unmarshal([]byte(resp), &out)
	}
	return out, resp
}

// aloneRule is an exception its author decided alone while the level was off;
// the level then asks for a second person on every finding.
func (h *rulePolicyHarness) aloneRule(org string, author policyUser, ruleID string) ruleOut {
	h.t.Helper()
	h.levels(org, "off", "off")
	r := h.createRule(author, "false_positive", "test_or_example_code", ruleID, http.StatusCreated)
	if r.Status != "approved" || r.Tier != "single" {
		h.t.Fatalf("decided alone: %+v", r)
	}
	h.levels(org, "all", "all")
	return r
}

func TestExceptionLevels_SecondPersonApprovesAgain_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, c := h.member(org, "admin"), h.member(org, "admin")
	old, _ := h.matchedFinding(org, "go.again", "low")
	r := h.aloneRule(org, a, "go.again")
	if st := h.findingStatus(old); st != "false_positive" {
		t.Fatalf("closed at approval: %s", st)
	}
	f, _ := h.matchedFinding(org, "go.again", "low")

	got := h.shortRule(c, r.ID)
	if got.Status != "approved" || got.NeedsTier != "peer" || got.Waiting == nil || *got.Waiting != 1 || got.Refusal != nil {
		t.Fatalf("read of an exception short of approval: %+v", got)
	}
	if st := h.findingStatus(old); st != "false_positive" {
		t.Fatalf("a raised level reopened a closed finding: %s", st)
	}
	h.refused(a, r.ID, "requester")
	out, _ := h.raise(c, r.ID, http.StatusOK)
	if out.Status != "approved" || out.Tier != "peer" || out.Applied != 1 {
		t.Fatalf("second person: %+v", out)
	}
	if st := h.findingStatus(f); st != "false_positive" {
		t.Fatalf("waiting finding: %s", st)
	}
	got = h.shortRule(c, r.ID)
	if got.NeedsTier != "" || got.Waiting != nil || got.BelowLevel {
		t.Fatalf("after the second approval: %+v", got)
	}
	// Enough approvals now: nothing left to approve.
	h.raise(c, r.ID, http.StatusBadRequest)
	var applied string
	if err := h.db.QueryRowContext(context.Background(), `SELECT details->>'applied_findings' FROM suppression_rule_audit
		WHERE suppression_rule_id = $1 AND action = 'approved' ORDER BY created_at DESC LIMIT 1`, r.ID).Scan(&applied); err != nil || applied != "1" {
		t.Fatalf("closing recorded with number %q (%v)", applied, err)
	}
}

// The tier of the moment of approval is stored, not the one of creation.
func TestExceptionLevels_StoresTheTierOfApproval_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, b, c := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	h.matchedFinding(org, "go.grow", "low")
	r := h.createRule(a, "accepted_risk", "compensating_control", "go.grow", http.StatusCreated)
	if r.Tier != "peer" {
		t.Fatalf("created: %+v", r)
	}
	h.matchedFinding(org, "go.grow", "critical")
	if out, _ := h.approveRule(b, r.ID, http.StatusOK); out.Status != "pending" {
		t.Fatalf("one approval over a critical finding: %+v", out)
	}
	if out, _ := h.approveRule(c, r.ID, http.StatusOK); out.Status != "approved" || out.Tier != "dual" {
		t.Fatalf("two approvals: %+v, want tier dual", out)
	}
	if got := h.getRule(a, r.ID); got.Tier != "dual" || got.Required != 2 {
		t.Fatalf("stored: %+v", got)
	}
}

// An earlier approval counts only from a person who may still approve and who
// did not change what the exception matches; the same person never counts
// twice.
func TestExceptionLevels_EarlierApprovals_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	setup := func(ruleID string) (org, id string, first, second, third policyUser) {
		org = h.org()
		a := h.member(org, "admin")
		first, second, third = h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
		h.matchedFinding(org, ruleID, "low")
		r := h.createRule(a, "accepted_risk", "compensating_control", ruleID, http.StatusCreated)
		if out, _ := h.approveRule(first, r.ID, http.StatusOK); out.Status != "approved" || out.Tier != "peer" {
			t.Fatalf("approved by one other person: %+v", out)
		}
		h.matchedFinding(org, ruleID, "critical") // now two people
		return org, r.ID, first, second, third
	}

	// Still counts: one more person completes it.
	_, id, first, second, _ := setup("go.prior.ok")
	h.refused(first, id, "already_signed")
	if out, _ := h.raise(second, id, http.StatusOK); out.Tier != "dual" || out.Applied != 1 {
		t.Fatalf("one more person: %+v", out)
	}

	// The first approver is suspended: two more people are needed.
	_, id, first, second, third := setup("go.prior.gone")
	h.exec(`UPDATE tenant_members SET status = 'suspended', suspended_at = now() WHERE user_id = $1`, first.id)
	if out, _ := h.raise(second, id, http.StatusOK); out.Tier != "peer" || out.Applied != 0 {
		t.Fatalf("after the first approver was suspended: %+v", out)
	}
	if out, _ := h.raise(third, id, http.StatusOK); out.Tier != "dual" || out.Applied != 1 {
		t.Fatalf("two people of today: %+v", out)
	}

	// The first approver lost the right to approve.
	org, id, first, second, third := setup("go.prior.right")
	h.exec(`UPDATE tenant_members SET role = 'member' WHERE user_id = $1`, first.id)
	h.customRoleMember(first, org, permission.SuppressionsRead)
	if out, _ := h.raise(second, id, http.StatusOK); out.Tier != "peer" || out.Applied != 0 {
		t.Fatalf("after the first approver lost the right: %+v", out)
	}
	if out, _ := h.raise(third, id, http.StatusOK); out.Tier != "dual" {
		t.Fatalf("two people of today: %+v", out)
	}

	// The first approver had changed what the exception matches before.
	_, id, first, second, third = setup("go.prior.editor")
	h.exec(`INSERT INTO suppression_rule_audit (suppression_rule_id, action, actor_id, details, created_at)
		VALUES ($1, 'updated', $2, '{"path_pattern":"src/**"}', now() - interval '1 day')`, id, first.id)
	h.refused(first, id, "editor")
	if out, _ := h.raise(second, id, http.StatusOK); out.Tier != "peer" || out.Applied != 0 {
		t.Fatalf("an editor's approval counted: %+v", out)
	}
	if out, _ := h.raise(third, id, http.StatusOK); out.Tier != "dual" {
		t.Fatalf("two people who changed nothing: %+v", out)
	}

	// An approval recorded for an older content never counts again.
	org, id, _, second, third = setup("go.prior.stale")
	h.exec(`UPDATE approval_signoffs SET created_at = now() - interval '2 days' WHERE tenant_id = $1 AND subject_id = $2`, org, id)
	h.exec(`INSERT INTO suppression_rule_audit (suppression_rule_id, action, actor_id, details, created_at)
		VALUES ($1, 'updated', NULL, '{"path_pattern":"src/**"}', now() - interval '1 day')`, id)
	h.exec(`UPDATE suppression_rules SET approved_by = requested_by WHERE id = $1`, id)
	if out, _ := h.raise(second, id, http.StatusOK); out.Tier != "peer" || out.Applied != 0 {
		t.Fatalf("an approval older than the last edit counted: %+v", out)
	}
	if out, _ := h.raise(third, id, http.StatusOK); out.Tier != "dual" {
		t.Fatalf("two approvals of the content of today: %+v", out)
	}
}

// Two people approve at the same time: the closing runs once.
func TestExceptionLevels_TwoAtOnce_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, b, c := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	r := h.aloneRule(org, a, "go.race")
	f, _ := h.matchedFinding(org, "go.race", "low")
	cur := h.getRule(b, r.ID)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, u := range []policyUser{b, c} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _ = h.do(u, http.MethodPost, "/api/v1/suppressions/"+r.ID+"/approve", `{"reviewed_updated_at":"`+cur.UpdatedAt+`"}`)
		}()
	}
	wg.Wait()
	if !(codes[0] == http.StatusOK && codes[1] == http.StatusConflict || codes[1] == http.StatusOK && codes[0] == http.StatusConflict) {
		t.Fatalf("answers %v, want one 200 and one 409", codes)
	}
	var approvals, closed int
	if err := h.db.QueryRowContext(context.Background(), `SELECT
		(SELECT count(*) FROM suppression_rule_audit WHERE suppression_rule_id = $1 AND action = 'approved'),
		(SELECT count(*) FROM finding_activities WHERE finding_id = $2 AND activity_type = 'status_changed')`, r.ID, f).Scan(&approvals, &closed); err != nil {
		t.Fatal(err)
	}
	if approvals != 2 || closed != 1 { // at creation, and now
		t.Fatalf("approved %d times, closed %d times", approvals, closed)
	}
}

// A stop during the closing leaves neither half the findings closed nor the
// approval recorded; approving again closes all of them.
func TestExceptionLevels_StopAndRepeat_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, c := h.member(org, "admin"), h.member(org, "admin")
	r := h.aloneRule(org, a, "go.stop")
	var ids []string
	for range 3 {
		f, _ := h.matchedFinding(org, "go.stop", "low")
		ids = append(ids, f)
	}
	name := "zz_stop_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	h.exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'stopped'; END $$`)
	h.exec(`CREATE TRIGGER ` + name + ` BEFORE INSERT ON finding_activities FOR EACH ROW
		WHEN (NEW.tenant_id = '` + org + `') EXECUTE FUNCTION ` + name + `()`)
	drop := func() { _, _ = h.db.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS `+name+`() CASCADE`) }
	t.Cleanup(drop)
	h.raise(c, r.ID, http.StatusInternalServerError)
	for _, id := range ids {
		if st := h.findingStatus(id); st != "confirmed" {
			t.Fatalf("finding %s after the stop", st)
		}
	}
	if got := h.shortRule(c, r.ID); got.Tier != "single" || got.Waiting == nil || *got.Waiting != 3 || got.Refusal != nil {
		t.Fatalf("exception after the stop: %+v", got)
	}
	drop()
	if out, _ := h.raise(c, r.ID, http.StatusOK); out.Applied != 3 || out.Tier != "peer" {
		t.Fatalf("approved again: %+v", out)
	}
}

type stubAssetRef struct {
	allowed func(ctx context.Context, asset string) bool
}

func (s stubAssetRef) AssertAssetRef(ctx context.Context, _, asset shared.ID) error {
	if s.allowed(ctx, asset.String()) {
		return nil
	}
	return shared.ErrNotFound
}

// The data scope decides as at a first approval, and the number of waiting
// findings is the reader's own: that others exist is not told.
func TestExceptionLevels_DataScope_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, restricted, full := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	r := h.aloneRule(org, a, "go.scope")
	_, mine := h.matchedFinding(org, "go.scope", "low")
	h.matchedFinding(org, "go.scope", "critical")
	allowed := func(ctx context.Context, asset string) bool {
		return middleware.GetUserID(ctx) != restricted.id || asset == mine
	}
	h.svc.SetAssetRefChecker(stubAssetRef{allowed})
	h.svc.SetScopeFilter(func(ctx context.Context, _ shared.ID, _ []shared.ID) (func(shared.ID) bool, error) {
		return func(id shared.ID) bool { return allowed(ctx, id.String()) }, nil
	})
	h.svc.SetScopeResolver(func(ctx context.Context, _ shared.ID) (*shared.DataScope, error) {
		if middleware.GetUserID(ctx) != restricted.id {
			return nil, nil
		}
		return &shared.DataScope{}, nil
	})
	if got := h.shortRule(full, r.ID); got.Waiting == nil || *got.Waiting != 2 || got.NeedsTier != "security" {
		t.Fatalf("full access: %+v", got)
	}
	got := h.shortRule(restricted, r.ID)
	if got.Waiting == nil || *got.Waiting != 1 || got.NeedsTier != "peer" {
		t.Fatalf("restricted reader: %+v, want their own finding only", got)
	}
	cur := h.getRule(restricted, r.ID)
	h.expect(restricted, http.MethodPost, "/api/v1/suppressions/"+r.ID+"/approve", `{"reviewed_updated_at":"`+cur.UpdatedAt+`"}`, http.StatusForbidden)
	if st := h.shortRule(full, r.ID).Tier; st != "single" {
		t.Fatalf("tier %s after a refused approval", st)
	}
}

// The list marks the exceptions whose approvals are below what the level asks
// of every finding; with the level off none is marked.
func TestExceptionLevels_ListMark_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a := h.member(org, "admin")
	h.aloneRule(org, a, "go.mark")
	marked := func() int {
		t.Helper()
		var out struct {
			Data []shortRuleOut `json:"data"`
		}
		if err := json.Unmarshal([]byte(h.expect(a, http.MethodGet, "/api/v1/suppressions", "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range out.Data {
			if r.BelowLevel {
				n++
			}
		}
		return n
	}
	if n := marked(); n != 1 {
		t.Fatalf("level always: %d marked, want 1", n)
	}
	h.levels(org, "off", "off")
	if n := marked(); n != 0 {
		t.Fatalf("level off: %d marked, want 0", n)
	}
}

// The finding tells which exception is short of approval; nothing once one
// that matches has enough.
func TestExceptionLevels_ShortOnFinding_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, c := h.member(org, "admin"), h.member(org, "admin")
	r := h.aloneRule(org, a, "go.short")
	h.aloneRule(org, a, "go.other")
	f, assetID := h.matchedFinding(org, "go.short", "low")
	ctx := context.Background()
	id := func(s string) shared.ID {
		v, err := shared.IDFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	match := suppression.FindingMatch{RuleID: "go.short", AssetID: id(assetID)}
	got, err := h.svc.ShortOn(ctx, id(org), id(f), match)
	if err != nil || got == nil || got.Rule.ID().String() != r.ID || got.Has != "single" || got.Needs != "peer" {
		t.Fatalf("short of approval: %+v, %v", got, err)
	}
	h.levels(org, "all", "all")
	h.raise(c, r.ID, http.StatusOK)
	if got, err = h.svc.ShortOn(ctx, id(org), id(f), match); err != nil || got != nil {
		t.Fatalf("after a second person approved: %+v, %v", got, err)
	}
}

// Deleting an exception keeps a finding closed only when another exception
// that is approved and not ended matches it.
func TestExceptionLevels_DeleteWithAnotherMatch_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	for _, tc := range []struct {
		name, sql, want string
	}{
		{"active", `SELECT $1::uuid`, "false_positive"},
		{"ended", `UPDATE suppression_rules SET expires_at = now() - interval '1 hour' WHERE id = $1`, "new"},
		{"waiting", `UPDATE suppression_rules SET status = 'pending' WHERE id = $1`, "new"},
	} {
		org := h.org()
		h.levels(org, "off", "off")
		a := h.member(org, "admin")
		ruleID := "go.del." + tc.name
		f, _ := h.matchedFinding(org, ruleID, "low")
		first := h.createRule(a, "false_positive", "test_or_example_code", ruleID, http.StatusCreated)
		second := h.createRule(a, "false_positive", "test_or_example_code", ruleID, http.StatusCreated)
		h.exec(tc.sql, second.ID)
		h.expect(a, http.MethodDelete, "/api/v1/suppressions/"+first.ID, "", http.StatusNoContent)
		if st := h.findingStatus(f); st != tc.want {
			t.Fatalf("%s: finding %s, want %s", tc.name, st, tc.want)
		}
	}
}

// Every created exception is recorded; one its author decided alone is
// recorded as such, at high severity.
func TestExceptionAudit_CreatedAndDecidedAlone_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a := h.member(org, "admin")
	h.createRule(a, "false_positive", "", "go.audit", http.StatusBadRequest)
	if n := countAudit(h.authzPolicyHarness, org, "suppression_rule.created"); n != 0 {
		t.Fatalf("a refused creation was recorded")
	}
	h.createRule(a, "false_positive", "test_or_example_code", "go.audit", http.StatusCreated)
	if c, d := countAudit(h.authzPolicyHarness, org, "suppression_rule.created"), countAudit(h.authzPolicyHarness, org, "suppression_rule.approved_alone"); c != 1 || d != 0 {
		t.Fatalf("waiting exception: created %d, decided alone %d", c, d)
	}
	h.levels(org, "off", "off")
	h.createRule(a, "false_positive", "test_or_example_code", "go.audit", http.StatusCreated)
	rows := h.auditRows(org, "suppression_rule.approved_alone")
	if len(rows) != 1 || rows[0].severity != "high" || rows[0].actor != a.id {
		t.Fatalf("decided alone: %+v", rows)
	}
	if n := countAudit(h.authzPolicyHarness, org, "suppression_rule.created"); n != 2 {
		t.Fatalf("created recorded %d times, want 2", n)
	}
}
