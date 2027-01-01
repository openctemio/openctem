package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A rule names what it covers (docs/specs/suppression-rule-criteria.md).
func TestSuppressionRuleCriteria_Routes_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		repo := postgres.NewSuppressionRepository(db)
		svc := suppression.NewService(repo, logger.NewNop())
		svc.SetApproverDirectory(repo)
		hs.Suppression = handler.NewSuppressionHandler(svc, logger.NewNop())
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	t.Cleanup(func() {
		for _, id := range []string{org, other} {
			h.exec(`DELETE FROM suppression_rules WHERE tenant_id = $1`, id)
		}
	})
	owner, admin, stranger := h.member(org, "owner"), h.member(org, "admin"), h.member(other, "owner")
	const base = "/api/v1/suppressions"
	request := func(criteria string) string {
		return `{"name":"fixtures","description":"only test fixtures match this","suppression_type":"false_positive","reason_code":"detection_error",` + criteria + `}`
	}
	count := func() (n int) {
		t.Helper()
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM suppression_rules WHERE tenant_id = $1`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, criteria := range []string{
		`"rule_id":"*"`, `"path_pattern":"**"`, `"path_pattern":"**/*"`, `"path_pattern":"/**"`,
		`"rule_id":"*","path_pattern":"**"`, `"rule_id":"*","tool_name":"semgrep"`,
	} {
		if body := h.expect(owner, http.MethodPost, base, request(criteria), http.StatusBadRequest); !strings.Contains(body, "name a rule ID, a path or an asset") {
			t.Errorf("%s: message %s", criteria, body)
		}
	}
	if n := count(); n != 0 {
		t.Fatalf("refused rules stored: %d", n)
	}

	type ruleOut struct {
		ID               string `json:"id"`
		Status           string `json:"status"`
		RuleID           string `json:"rule_id"`
		UpdatedAt        string `json:"updated_at"`
		CoversEverything bool   `json:"covers_everything"`
	}
	read := func(id string) (out ruleOut) {
		t.Helper()
		if err := json.Unmarshal([]byte(h.expect(owner, http.MethodGet, base+"/"+id, "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	var made ruleOut
	if err := json.Unmarshal([]byte(h.expect(owner, http.MethodPost, base, request(`"rule_id":"semgrep.*"`), http.StatusCreated)), &made); err != nil {
		t.Fatal(err)
	}
	h.expect(owner, http.MethodPut, base+"/"+made.ID, `{"rule_id":"*"}`, http.StatusBadRequest)
	if got := read(made.ID); got.RuleID != "semgrep.*" || got.CoversEverything {
		t.Errorf("after a refused change: %+v", got)
	}

	// Rules stored before the check.
	stored := func(status string) (id string) {
		t.Helper()
		if err := h.db.QueryRowContext(context.Background(), `INSERT INTO suppression_rules
			(tenant_id, name, rule_id, suppression_type, status, requested_by, expires_at)
			VALUES ($1, 'stored earlier', '*', 'false_positive', $2, $3, now() + interval '90 days') RETURNING id`, org, status, owner.id).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	pending, approved := stored("pending"), stored("approved")
	if got := read(pending); !got.CoversEverything {
		t.Error("the stored pending rule is not marked")
	}
	h.expect(admin, http.MethodPost, base+"/"+pending+"/approve", `{"reviewed_updated_at":"`+read(pending).UpdatedAt+`"}`, http.StatusBadRequest)
	if got := read(pending); got.Status != "pending" {
		t.Errorf("after a refused approval: %s", got.Status)
	}
	h.expect(admin, http.MethodPost, base+"/"+pending+"/reject", `{"reason":"names nothing"}`, http.StatusOK)

	var list struct {
		Data []ruleOut `json:"data"`
	}
	if err := json.Unmarshal([]byte(h.expect(owner, http.MethodGet, base, "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	marked := map[string]bool{}
	for _, r := range list.Data {
		marked[r.ID] = r.CoversEverything
		if r.ID == approved && r.Status != "approved" {
			t.Errorf("the stored rule changed to %s", r.Status)
		}
	}
	if !marked[approved] || marked[made.ID] {
		t.Errorf("marks: stored %v, narrow %v", marked[approved], marked[made.ID])
	}
	if body := h.expect(stranger, http.MethodGet, base, "", http.StatusOK); strings.Contains(body, approved) || strings.Contains(body, "covers_everything") {
		t.Errorf("another organization sees %s", body)
	}
	h.expect(stranger, http.MethodGet, base+"/"+approved, "", http.StatusNotFound)
}
