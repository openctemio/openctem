package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	compliancesvc "github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// TestComplianceFindingCountsAndAudit_DB: a control carries the number of open
// mapped findings the caller may see (data scope, pentest membership), and no
// number at all for a caller who may not read findings and mappings. Every
// assessment and mapping change is audited with the values before and after.
func TestComplianceFindingCountsAndAudit_DB(t *testing.T) {
	s := seedComplianceControl(t)
	other := seedComplianceControl(t)
	member, admin := shared.NewID().String(), s.actor
	s.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'cp')`, member, member+"@example.com")
	t.Cleanup(func() { _, _ = s.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, member) })

	inScope, outScope, campaign := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	for _, a := range []string{inScope, outScope} {
		s.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`, a, s.tenant, a+".example.com")
	}
	s.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, member, s.tenant, inScope)
	s.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'cp')`, campaign, s.tenant)
	addFinding := func(asset, status string, pentest bool) string {
		id := shared.NewID().String()
		source, camp := "sast", any(nil)
		if pentest {
			source, camp = "pentest", campaign
		}
		s.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, pentest_campaign_id)
		        VALUES ($1, $2, $3, $4, 'cp', 'f', 'low', $5, $6, $7)`, id, s.tenant, asset, source, status, "cp-"+id, camp)
		return id
	}
	mapped := []string{
		addFinding(inScope, "new", false),
		addFinding(outScope, "new", false),
		addFinding(inScope, "resolved", false),
		addFinding(inScope, "new", true),
	}

	db := &postgres.DB{DB: s.db}
	log := logger.NewNop()
	svc := compliancesvc.NewComplianceService(
		postgres.NewComplianceFrameworkRepository(db), postgres.NewComplianceControlRepository(db),
		postgres.NewComplianceAssessmentRepository(db), postgres.NewComplianceMappingRepository(db), log)
	svc.SetFindingRepository(postgres.NewFindingRepository(db))
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log))
	svc.SetAudit(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	h := NewComplianceHandler(svc, log)

	actx := auditapp.AuditContext{TenantID: s.tenant, ActorID: admin}
	var mappingID string
	for _, f := range mapped {
		m, err := svc.MapFindingToControl(context.Background(), s.tenant, f, s.control, admin, "direct", actx)
		if err != nil {
			t.Fatalf("map: %v", err)
		}
		mappingID = m.ID().String()
	}
	for _, body := range []map[string]any{
		{"framework_id": s.framework, "status": "partial", "notes": "first note"},
		{"framework_id": s.framework, "status": "implemented", "notes": ""},
	} {
		if code, out := callCompliance(h.UpdateAssessment, http.MethodPost, s.tenant, admin, true, nil, s.control, body); code != http.StatusOK {
			t.Fatalf("assess: %d %s", code, out)
		}
	}

	both := []string{permission.FindingsRead.String(), permission.ComplianceMappingsRead.String()}
	// counts reads finding_count from the three reads that carry it, as raw
	// JSON, "absent" when the answer has no such field.
	counts := func(tenant, user string, isAdmin bool, perms []string, control, framework string) map[string]string {
		t.Helper()
		got := map[string]string{}
		for name, call := range map[string]struct {
			fn http.HandlerFunc
			id string
		}{"control": {h.GetControl, control}, "controls": {h.ListControls, framework}, "assessments": {h.ListAssessments, ""}} {
			code, out := callCompliance(call.fn, http.MethodGet, tenant, user, isAdmin, perms, call.id, nil)
			if code != http.StatusOK {
				t.Fatalf("%s: %d %s", name, code, out)
			}
			var res map[string]any
			if err := json.Unmarshal(out, &res); err != nil {
				t.Fatal(err)
			}
			if name != "control" {
				rows, _ := res["data"].([]any)
				if len(rows) == 0 {
					continue
				}
				res, _ = rows[0].(map[string]any)
			}
			got[name] = "absent"
			if n, present := res["finding_count"]; present {
				raw, _ := json.Marshal(n)
				got[name] = string(raw)
			}
		}
		return got
	}
	expect := func(label string, got map[string]string, want string) {
		t.Helper()
		for name, v := range got {
			if v != want {
				t.Errorf("%s, %s: finding_count %s, want %s", label, name, v, want)
			}
		}
	}
	// The resolved finding is not open. An administrator sees every pentest
	// finding; a member outside the campaign does not count it.
	expect("admin", counts(s.tenant, admin, true, nil, s.control, s.framework), "3")
	expect("member", counts(s.tenant, member, false, both, s.control, s.framework), "1")
	expect("no findings:read", counts(s.tenant, member, false, both[1:], s.control, s.framework), "absent")
	expect("no mappings read", counts(s.tenant, member, false, both[:1], s.control, s.framework), "absent")
	// Another organization: its own control has none, and this one is not its.
	expect("other organization", counts(other.tenant, other.actor, true, nil, other.control, other.framework), "0")
	if code, out := callCompliance(h.GetControl, http.MethodGet, other.tenant, other.actor, true, nil, s.control, nil); code != http.StatusNotFound {
		t.Errorf("another organization read the control: %d %s", code, out)
	}

	if err := svc.UnmapFindingFromControl(context.Background(), other.tenant, mappingID, auditapp.AuditContext{TenantID: other.tenant}); err == nil {
		t.Error("another organization removed the mapping")
	}
	if err := svc.UnmapFindingFromControl(context.Background(), s.tenant, mappingID, actx); err != nil {
		t.Fatalf("unmap: %v", err)
	}

	audit := func(tenant, action string) []string {
		t.Helper()
		rows, err := s.db.QueryContext(context.Background(),
			`SELECT COALESCE(changes::text,'') FROM audit_logs WHERE tenant_id = $1 AND action = $2 ORDER BY id`, tenant, action)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := audit(s.tenant, "compliance.assessment_updated")
	if len(got) != 2 || !strings.Contains(strings.Join(got, ""), "first note") {
		t.Errorf("assessment audit = %v, want two entries holding the replaced note", got)
	}
	if got := audit(s.tenant, "compliance.finding_mapped"); len(got) != len(mapped) {
		t.Errorf("mapped audit entries = %d, want %d", len(got), len(mapped))
	}
	if got := audit(s.tenant, "compliance.finding_unmapped"); len(got) != 1 {
		t.Errorf("unmapped audit entries = %d, want 1", len(got))
	}
	if got := audit(other.tenant, "compliance.finding_unmapped"); len(got) != 0 {
		t.Errorf("a refused removal was audited as done: %v", got)
	}
}
