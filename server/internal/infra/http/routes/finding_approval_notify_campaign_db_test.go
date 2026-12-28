package routes

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// A request about a pentest finding is announced, reminded and counted in the
// daily digest only for the approvers who may open the finding: in-app and by
// email, neither its title nor that it waits reaches an approver outside the
// campaign, or a client it was never published to.
func TestFindingApprovals_NotifyFollowsThePentestCampaign_DB(t *testing.T) {
	const title = "HIDDEN-TITLE"
	rec := &approvalNoticeRecorder{}
	h := newFindingApprovalHarness(t, withDataScope, func(svc *finding.VulnerabilityService, _ *handler.VulnerabilityHandler, db *postgres.DB) {
		svc.SetApprovalNotifier(postgres.NewScopeActorRepository(db), rec, rec, "https://console.example.com")
	})
	org := h.tenantWithFindings()
	h.t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM finding_approval_digest_sent WHERE tenant_id = $1`,
			`DELETE FROM finding_status_approvals WHERE tenant_id = $1`,
			`DELETE FROM findings WHERE tenant_id = $1`,
			`DELETE FROM pentest_campaign_members WHERE tenant_id = $1`,
			`DELETE FROM pentest_campaigns WHERE tenant_id = $1`,
		} {
			_, _ = h.db.ExecContext(context.Background(), q, org)
		}
	})
	owner := h.member(org, "owner")
	requester, reviewer, client, outsider := h.member(org, "member"), h.member(org, "member"), h.member(org, "member"), h.member(org, "member")
	h.customRoleMember(requester, org, permission.FindingsWrite, permission.FindingsRead)
	h.mintToken(&requester, org)
	fid, asset := h.scopedFinding(org)
	campaign := uuid.NewString()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, campaign, org)
	h.exec(`UPDATE findings SET source = 'pentest', status = 'in_review', title = $2, pentest_campaign_id = $3 WHERE id = $1`, fid, title, campaign)
	for u, role := range map[string]string{requester.id: "lead", reviewer.id: "reviewer", client.id: "client"} {
		h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`, org, campaign, u, role)
	}
	// Every approver has the asset in their data scope: only the campaign decides.
	for _, u := range []policyUser{reviewer, client, outsider} {
		h.customRoleMember(u, org, permission.FindingsApprove, permission.FindingsRead)
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, u.id, org, asset)
	}
	request := uuid.NewString()
	h.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, requested_by, justification, status)
		VALUES ($1, $2, $3, 'accepted', $4, 'compensating control', 'pending')`, request, org, fid, requester.id)

	want, wantMail := []string{owner.id, reviewer.id}, []string{emailOf(owner), emailOf(reviewer)}
	slices.Sort(want)
	slices.Sort(wantMail)
	ourMail := []string{emailOf(owner), emailOf(requester), emailOf(reviewer), emailOf(client), emailOf(outsider)}
	check := func(what string) {
		t.Helper()
		var got, mails []string
		text := ""
		// A digest run covers every organization of the test database: ours only.
		for _, p := range rec.inApp {
			if p.TenantID.String() == org {
				got = append(got, p.AudienceID.String())
				text += p.Title + p.Body
			}
		}
		for i, to := range rec.emails {
			for _, a := range to {
				if slices.Contains(ourMail, a) {
					mails = append(mails, a)
					text += rec.bodies[i]
				}
			}
		}
		slices.Sort(got)
		slices.Sort(mails)
		if !slices.Equal(got, want) || !slices.Equal(mails, wantMail) {
			t.Errorf("%s: in-app %v, email %v; want the owner %s and the reviewer %s only (client %s, outside the campaign %s)",
				what, got, mails, owner.id, reviewer.id, client.id, outsider.id)
		}
		if !strings.Contains(text, title) {
			t.Errorf("%s: the people who may open the finding are not told its title: %s", what, text)
		}
		rec.reset()
	}

	h.expect(requester, http.MethodPost, "/api/v1/approvals/"+request+"/remind", "", http.StatusOK)
	check("reminder")
	if _, err := h.svc.SendApprovalDigests(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("digest")
}
