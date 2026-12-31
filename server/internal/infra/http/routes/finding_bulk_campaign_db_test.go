package routes

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	appremediation "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A change that names findings by id answers for a finding of a campaign the
// caller is not in exactly as for an id that does not exist, and leaves it as
// it is. An administrator, who opens it, gets the reason.
func TestBulkByID_FindingOfAnotherCampaign_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.vuln.SetAssigneeChecker(postgres.NewAccessControlRepository(&postgres.DB{DB: h.db}))
	hidden, missing := h.findingP, shared.NewID()
	perms := append(rgVerifierPerms(), permission.FindingsAssign.String())
	ids := func(id shared.ID) []string { return []string{id.String()} }
	for _, c := range []struct {
		name, path, status string
		body               func(id shared.ID) map[string]any
	}{
		{"status", "/api/v1/findings/bulk/status", "confirmed", func(id shared.ID) map[string]any {
			return map[string]any{"finding_ids": ids(id), "status": "in_progress"}
		}},
		{"assignee", "/api/v1/findings/bulk/assign", "confirmed", func(id shared.ID) map[string]any {
			return map[string]any{"finding_ids": ids(id), "user_id": h.memberA.String()}
		}},
		{"dry run", "/api/v1/findings/transitions/preview", "confirmed", func(id shared.ID) map[string]any {
			return map[string]any{"finding_ids": ids(id), "to": "in_progress"}
		}},
		{"verify", "/api/v1/findings/actions/verify", "fix_applied", func(id shared.ID) map[string]any {
			return map[string]any{"finding_ids": ids(id), "note": "patched"}
		}},
		{"verify, not claimed", "/api/v1/findings/actions/verify", "confirmed", func(id shared.ID) map[string]any {
			return map[string]any{"finding_ids": ids(id), "note": "patched"}
		}},
		{"reject the fix", "/api/v1/findings/actions/reject-fix", "confirmed", func(id shared.ID) map[string]any {
			return map[string]any{"finding_ids": ids(id), "reason": "still there"}
		}},
		{"duplicate", "/api/v1/findings/" + h.findingA.String() + "/duplicates", "confirmed", func(id shared.ID) map[string]any {
			return map[string]any{"finding_id": id.String()}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h.exec(`UPDATE findings SET status = $2 WHERE id = $1`, hidden.String(), c.status)
			ask := func(user shared.ID, admin bool, id shared.ID) string {
				var code int
				var body string
				if admin {
					code, body = h.do(user, true, http.MethodPost, c.path, c.body(id))
				} else {
					code, body = h.doPerms(user, perms, http.MethodPost, c.path, c.body(id))
				}
				return http.StatusText(code) + " " + strings.ReplaceAll(body, id.String(), "ID")
			}
			for who, user := range map[string]shared.ID{"sees the asset": h.memberA, "sees every asset": h.memberFull} {
				if got, want := ask(user, false, hidden), ask(user, false, missing); got != want {
					t.Errorf("%s: %s\nwant the answer for no finding: %s", who, got, want)
				}
			}
			if ask(h.owner, true, hidden) == ask(h.owner, true, missing) {
				t.Error("an administrator is told that the finding does not exist")
			}
			if st, _, to := h.findingState(hidden); st != c.status || to != "" {
				t.Errorf("the finding is %s, assigned to %q", st, to)
			}
		})
	}
}

// noAIGate lets every request use AI: the harness does not say who is signed in.
type noAIGate struct{}

func (noAIGate) Require(context.Context, shared.ID, shared.ID, aiaccess.Level) error { return nil }

// The same for the objects that take findings by id: a compensating control,
// an AI check and a remediation task.
func TestLinkByID_FindingOfAnotherCampaign_DB(t *testing.T) {
	saved := aiAccess
	aiAccess = noAIGate{}
	t.Cleanup(func() { aiAccess = saved })
	h := newDSHarness(t)
	db := &postgres.DB{DB: h.db}
	controls := handler.NewCompensatingControlHandler(h.db, logger.NewNop()).WithDataScope(h.enforcer)
	controls.SetFindings(postgres.NewRemediationTaskRepository(db))
	controls.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()))
	registerCompensatingControlRoutes(h.router, controls, Middleware(h.dsAuth), nil, passthrough)
	hidden, missing, campaign, control := h.dupFinding(h.assetA, "pentest", "confirmed"), shared.NewID(), shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'campaign')`, campaign.String(), h.tenant.String())
	h.exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, hidden.String(), campaign.String())
	h.exec(`INSERT INTO compensating_controls (id, tenant_id, name, control_type, status, reduction_factor)
		VALUES ($1, $2, 'ctl', 'segmentation', 'active', 0.9)`, control.String(), h.tenant.String())

	t.Run("compensating control", func(t *testing.T) {
		other, foreignAsset, foreign := shared.NewID().String(), shared.NewID().String(), shared.NewID()
		h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'other', $2)`, other, "ds-"+other)
		t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'other.example.com', 'domain', 'public', 'high')`, foreignAsset, other)
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, 'sast', 'ds-tool', 'other', 'high', $1::text, 'confirmed')`, foreign.String(), other, foreignAsset)

		link := func(user shared.ID, admin bool, ids ...shared.ID) (int, string) {
			names := make([]string, len(ids))
			for i, id := range ids {
				names[i] = id.String()
			}
			return authz170Do(t, h, user, admin, []string{permission.CompensatingControlsWrite.String()}, http.MethodPost,
				"/api/v1/compensating-controls/"+control.String()+"/findings", map[string]any{"finding_ids": names})
		}
		audited := func() (n int) {
			if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = $2`,
				h.tenant.String(), string(auditdom.ActionCompensatingControlFindingsLinked)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		linked := func() (n int) {
			_ = h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM compensating_control_findings WHERE control_id = $1`, control.String()).Scan(&n)
			return n
		}
		for who, user := range map[string]shared.ID{"sees the asset": h.memberA, "sees every asset": h.memberFull} {
			_, want := link(user, false, hidden)
			for name, ids := range map[string][]shared.ID{"of a campaign": {hidden}, "no finding": {missing}, "of another organization": {foreign},
				"of a campaign, beside one they open": {h.findingA, hidden}, "no finding, beside one they open": {h.findingA, missing},
				"of another organization, beside one they open": {h.findingA, foreign}} {
				if code, body := link(user, false, ids...); code != http.StatusNotFound || body != want || linked() != 0 || audited() != 0 {
					t.Errorf("%s, %s: %d %s, %d linked, %d audited", who, name, code, body, linked(), audited())
				}
			}
		}
		for name, id := range map[string]shared.ID{"no finding": missing, "of another organization": foreign} {
			if code, _ := link(h.owner, true, id); code != http.StatusNotFound || linked() != 0 || audited() != 0 {
				t.Errorf("an administrator, %s: %d, %d linked, %d audited", name, code, linked(), audited())
			}
		}
		if code, _ := link(h.owner, true, hidden); code != http.StatusNoContent || linked() != 1 || audited() != 1 {
			t.Errorf("an administrator: %d, %d linked, %d audited", code, linked(), audited())
		}
	})

	t.Run("AI check", func(t *testing.T) {
		perms := []string{permission.FindingsRead.String(), permission.FindingsWrite.String(), permission.FindingsBulkUpdate.String(),
			permission.AITriageRead.String(), permission.AITriageTrigger.String()}
		for who, id := range map[string]shared.ID{"of a campaign": hidden, "no finding": missing} {
			code, body := h.doWithPerms(h.memberFull, perms, http.MethodPost, aiChecksPath, map[string]any{"finding_ids": []string{id.String()}, "level": "advise"})
			if code != http.StatusNotFound {
				t.Errorf("%s, alone: %d %.200s", who, code, body)
			}
			code, body = h.doWithPerms(h.memberFull, perms, http.MethodPost, aiChecksPath,
				map[string]any{"finding_ids": []string{h.findingA.String(), id.String()}, "level": "advise"})
			if code != http.StatusAccepted || !strings.Contains(body, `"not_found":1`) {
				t.Errorf("%s, beside one they open: %d %.200s", who, code, body)
			}
		}
	})

	t.Run("remediation task", func(t *testing.T) {
		tasks := appremediation.NewTaskService(postgres.NewRemediationTaskRepository(&postgres.DB{DB: h.db}), logger.NewNop())
		tasks.SetDataScope(h.enforcer)
		create := func(user shared.ID, admin bool, in appremediation.CreateTaskInput) error {
			ctx := context.WithValue(context.Background(), middleware.UserIDKey, user.String())
			ctx = context.WithValue(ctx, middleware.IsAdminKey, admin)
			in.TenantID, in.ActorID, in.Title = h.tenant, &user, "task"
			_, err := tasks.CreateTask(ctx, in, auditapp.AuditContext{})
			return err
		}
		for _, status := range []string{"confirmed", "resolved"} {
			h.exec(`UPDATE findings SET status = $2 WHERE id = $1`, hidden.String(), status)
			for name, id := range map[string]shared.ID{"of a campaign": hidden, "no finding": missing} {
				if err := create(h.memberFull, false, appremediation.CreateTaskInput{FindingIDs: []shared.ID{id}}); !errors.Is(err, appremediation.ErrTaskFindingNotFound) {
					t.Errorf("%s, %s: %v", name, status, err)
				}
				if err := create(h.memberFull, false, appremediation.CreateTaskInput{FindingIDs: []shared.ID{h.findingA}, RelatedIDs: []shared.ID{id}}); !errors.Is(err, appremediation.ErrTaskFindingNotFound) {
					t.Errorf("%s, %s, as related: %v", name, status, err)
				}
			}
		}
		h.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, hidden.String())
		// Work of the system, without a person, is not narrowed. The harness
		// takes a context without a person for an API key.
		tasks.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(context.Context) datascope.Caller { return datascope.Caller{} }, logger.NewNop()))
		if _, err := tasks.CreateTask(context.Background(), appremediation.CreateTaskInput{TenantID: h.tenant, Title: "task",
			FindingIDs: []shared.ID{h.findingA}, RelatedIDs: []shared.ID{hidden}}, auditapp.AuditContext{}); err != nil {
			t.Errorf("without a person, as related: %v", err)
		}
		tasks.SetDataScope(h.enforcer)
		if err := create(h.owner, true, appremediation.CreateTaskInput{FindingIDs: []shared.ID{hidden}}); !errors.Is(err, appremediation.ErrTaskFindingPentest) {
			t.Errorf("an administrator: %v", err)
		}
	})
}
