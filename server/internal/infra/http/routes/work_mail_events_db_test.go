package routes

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// toldMail records what would be queued: "kind person item".
type toldMail struct{ got []string }

func (m *toldMail) Tell(_ context.Context, ev workmail.Event) {
	for _, u := range ev.UserIDs {
		for _, id := range ev.ItemIDs {
			if ev.ActorID == nil || *ev.ActorID != u {
				m.got = append(m.got, string(ev.Kind)+" "+u.String()+" "+id.String())
			}
		}
	}
}

func (m *toldMail) take(t *testing.T, name string, want ...string) {
	t.Helper()
	slices.Sort(m.got)
	slices.Sort(want)
	if !slices.Equal(m.got, want) {
		t.Errorf("%s: told %v, want %v", name, m.got, want)
	}
	m.got = nil
}

// R1, R8: what queues an e-mail about a finding, and for whom. A watcher and
// the person who did it get none.
func TestWorkMailEvents_Finding_DB(t *testing.T) {
	h := newFanoutHarness(t)
	mail := &toldMail{}
	h.vuln.SetWorkMail(mail)
	h.watch(h.scoped, "subscribed")
	id, tenant, owner, lan := h.findingA.String(), h.tenant.String(), h.owner.String(), h.memberA
	say := func(k workmail.Kind) string { return string(k) + " " + lan.String() + " " + id }
	status := func(to, actor string) {
		t.Helper()
		if _, err := h.vuln.UpdateFindingStatus(h.ctx(), id, tenant, finding.UpdateFindingStatusInput{Status: to, Resolution: "n", ActorID: actor,
			HasVerifyPermission: true, HasFixApplyPermission: true, HasApprovePermission: true}); err != nil {
			t.Fatalf("%s: %v", to, err)
		}
	}
	h.exec(`UPDATE findings SET status = 'confirmed', severity = 'low', assigned_to = NULL WHERE id = $1`, id)

	if _, err := h.vuln.AssignFinding(h.ctx(), id, tenant, lan.String(), owner); err != nil {
		t.Fatal(err)
	}
	mail.take(t, "assigned", say(workmail.KindAssigned))
	h.exec(`UPDATE findings SET assigned_to = NULL WHERE id = $1`, id)
	if _, err := h.vuln.AssignFinding(h.ctx(), id, tenant, lan.String(), lan.String()); err != nil {
		t.Fatal(err)
	}
	mail.take(t, "assigned by themselves")

	status("in_progress", owner)
	mail.take(t, "a move that asks nothing of them")
	status("fix_applied", lan.String())
	mail.take(t, "their own claim")
	status("in_progress", owner)
	mail.take(t, "fix rejected", say(workmail.KindFixRejected))
	status("fix_applied", lan.String())
	mail.take(t, "claimed again")
	status("resolved", owner)
	mail.take(t, "fix verified", say(workmail.KindFixVerified))

	h.vuln.NotifyRegression(context.Background(), h.tenant, h.findingA, true, "seen again")
	mail.take(t, "regressed", say(workmail.KindRegressed))
}

// A batch queues each finding, so the e-mail counts and links them.
func TestWorkMailEvents_Batches_DB(t *testing.T) {
	h := newFanoutHarness(t)
	mail := &toldMail{}
	h.vuln.SetWorkMail(mail)
	second := shared.NewID()
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status) VALUES ($1::uuid, $2, $3, 'dast', 't', 'm', 'low', $1::text, 'confirmed')`,
		second.String(), h.tenant.String(), h.assetA.String())
	h.exec(`UPDATE findings SET status = 'confirmed', severity = 'low', assigned_to = NULL WHERE id = $1`, h.findingA.String())
	both := []string{h.findingA.String(), second.String()}
	want := func(k workmail.Kind) []string {
		return []string{string(k) + " " + h.memberA.String() + " " + both[0], string(k) + " " + h.memberA.String() + " " + both[1]}
	}
	if _, err := h.vuln.BulkAssignFindings(h.ctx(), h.tenant.String(), finding.BulkAssignInput{FindingIDs: both, UserID: h.memberA.String(), AssignerID: h.owner.String()}); err != nil {
		t.Fatal(err)
	}
	mail.take(t, "bulk assign", want(workmail.KindAssigned)...)

	h.exec(`UPDATE findings SET status = 'resolved' WHERE id = ANY($1::uuid[])`, "{"+both[0]+","+both[1]+"}")
	h.vuln.AfterStatusMoves(h.ctx(), h.tenant, h.owner.String(), []vulnerability.StatusMove{
		{FindingID: h.findingA, Old: vulnerability.FindingStatusFixApplied, New: vulnerability.FindingStatusResolved},
		{FindingID: second, Old: vulnerability.FindingStatusFixApplied, New: vulnerability.FindingStatusResolved},
	})
	mail.take(t, "bulk verify", want(workmail.KindFixVerified)...)
}

// The person who asked is e-mailed about the decision, not about their own
// withdrawal.
func TestWorkMailEvents_RequestDecided_DB(t *testing.T) {
	rec, mail := &approvalNoticeRecorder{}, &toldMail{}
	h := newFindingApprovalHarness(t, withDataScope, func(svc *finding.VulnerabilityService, _ *handler.VulnerabilityHandler, db *postgres.DB) {
		svc.SetApprovalNotifier(postgres.NewScopeActorRepository(db), rec, rec, "https://console.example.com")
		svc.SetAssigneeChecker(postgres.NewAccessControlRepository(db))
		svc.SetWorkMail(mail)
	})
	org := h.tenantWithFindings()
	h.member(org, "owner")
	admin, requester := h.member(org, "admin"), h.member(org, "member")
	h.customRoleMember(requester, org, permission.FindingsWrite, permission.FindingsRead)
	h.mintToken(&requester, org)
	ask := func() (string, string) {
		f, asset := h.scopedFinding(org)
		h.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f)
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, requester.id, org, asset)
		return f, h.requestStatus(requester, f, "false_positive")
	}
	f1, a1 := ask()
	h.expect(admin, http.MethodPost, "/api/v1/approvals/"+a1+"/approve", "", http.StatusOK)
	mail.take(t, "approved", string(workmail.KindRequestDecided)+" "+requester.id+" "+f1)
	f2, a2 := ask()
	h.expect(admin, http.MethodPost, "/api/v1/approvals/"+a2+"/reject", `{"reason":"SECRET"}`, http.StatusOK)
	mail.take(t, "rejected", string(workmail.KindRequestDecided)+" "+requester.id+" "+f2)
	_, a3 := ask()
	h.expect(requester, http.MethodPost, "/api/v1/approvals/"+a3+"/cancel", "", http.StatusOK)
	mail.take(t, "withdrawn")
}
