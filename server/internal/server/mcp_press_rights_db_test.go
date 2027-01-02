package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// rightsKind is one kind of change an application can ask for.
type rightsKind struct {
	args map[string]any
	// state is what the change would change.
	state func() string
}

// rightsKinds asks for every change of the tool list on the asset, a finding
// of p there, and the campaign p is in.
var rightsKinds = map[string]func(r *mcpPermRig, p mcpPerson, asset string) rightsKind{
	"add_finding_comment": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.seedFinding(r.tenantA, asset)
		return rightsKind{map[string]any{"finding_id": id, "content": "looks real"}, func() string {
			return r.one(`SELECT count(*)::text FROM finding_comments WHERE finding_id = $1`, id)
		}}
	},
	"save_tasks": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.seedFinding(r.tenantA, asset)
		return rightsKind{map[string]any{"tasks": []map[string]any{{"title": "Fix it", "finding_ids": []string{id}}}}, func() string {
			return r.one(`SELECT count(*)::text FROM remediation_task_members WHERE finding_id = $1`, id)
		}}
	},
	"update_findings": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.seedFinding(r.tenantA, asset)
		r.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, id)
		return rightsKind{map[string]any{"finding_ids": []string{id}, "status": "confirmed"}, func() string { return r.statusOf(id) }}
	},
	"request_retest": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.retestable(asset)
		return rightsKind{map[string]any{"finding_ids": []string{id}}, func() string { return r.retestsOf(id) }}
	},
	"mark_duplicate": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.seedFinding(r.tenantA, asset)
		return rightsKind{duplicatePairs([2]string{id, r.seedFinding(r.tenantA, asset)}), func() string { return r.foldedInto(id) }}
	},
	"request_severity": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.seedFinding(r.tenantA, asset)
		r.exec(`UPDATE findings SET severity = 'low' WHERE id = $1`, id)
		return rightsKind{map[string]any{"finding_id": id, "severity": "critical", "reason": "it is on the internet"}, func() string {
			return r.one(`SELECT severity FROM findings WHERE id = $1`, id)
		}}
	},
	"report_fix": func(r *mcpPermRig, p mcpPerson, asset string) rightsKind {
		id := r.inProgress(asset, p.id.String())
		return rightsKind{map[string]any{"finding_ids": []string{id}, "note": "patched"}, func() string { return r.statusOf(id) }}
	},
	"undo_change": func(r *mcpPermRig, p mcpPerson, asset string) rightsKind {
		// A change the person's own connection made at once, as recorded.
		id := r.seedFinding(r.tenantA, asset)
		r.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, id)
		change := r.one(`INSERT INTO mcp_ai_changes (tenant_id, user_id, grant_id, run_id, call_id, finding_id, old_status, new_status)
			VALUES ($1, $2, $3, $4, $5, $6, 'new', 'confirmed') RETURNING id::text`,
			r.tenantA.String(), p.id.String(), r.grantOf(p), r.uid(), r.uid(), id)
		return rightsKind{map[string]any{"change_ids": []string{change}}, func() string { return r.statusOf(id) }}
	},
	"propose_finding_status": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		id := r.seedFinding(r.tenantA, asset)
		return rightsKind{map[string]any{"finding_id": id, "status": "false_positive", "closure_reason": "detection_error", "justification": "a test page"}, func() string {
			return r.one(`SELECT count(*)::text FROM finding_status_approvals WHERE finding_id = $1`, id)
		}}
	},
	"withdraw_request": func(r *mcpPermRig, p mcpPerson, asset string) rightsKind {
		// Written here: an administrator's own request does not wait.
		id := r.one(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, status)
			VALUES ($1, $2, 'false_positive', $3, 'pending') RETURNING id::text`, r.tenantA.String(), r.seedFinding(r.tenantA, asset), p.id.String())
		return rightsKind{map[string]any{"approval_id": id}, func() string {
			return r.one(`SELECT status FROM finding_status_approvals WHERE id = $1`, id)
		}}
	},
	"draft_pentest_finding": func(r *mcpPermRig, _ mcpPerson, asset string) rightsKind {
		return rightsKind{map[string]any{"campaign_id": r.campaign, "title": "Open cart " + asset, "severity": "high", "description": "The cart of others is open.", "affected_targets": []string{"https://shop.example.com"}}, func() string {
			return r.one(`SELECT count(*)::text FROM findings WHERE pentest_campaign_id = $1`, r.campaign)
		}}
	},
}

// alwaysAsked are the changes that wait for a person wherever others run at
// once, because nobody can take them back.
var alwaysAsked = map[string]bool{"mark_duplicate": true}

// lowerBehindTheCache runs lower, which leaves p with less in the database
// only: the cache of permissions still has what they could do before.
func (r *mcpPermRig) lowerBehindTheCache(p mcpPerson, lower func()) {
	r.t.Helper()
	read := func() []string {
		held, err := r.services.PermCache.GetPermissionsWithFallback(r.t.Context(), r.tenantA.String(), p.id.String())
		if err != nil {
			r.t.Fatal(err)
		}
		return held
	}
	read()
	lower()
	if held := read(); !slices.Contains(held, "findings:comment") {
		r.t.Fatalf("the old rights are not cached: %v", held)
	}
}

func (r *mcpPermRig) viewerInTheDatabase(p mcpPerson) {
	r.exec(`UPDATE tenant_members SET role = 'viewer' WHERE user_id = $1 AND tenant_id = $2`, p.id.String(), r.tenantA.String())
}

// inTeamOfMembers puts p in a team that gives its people what the member role
// has. A built-in role is not bound to a team, so the team gets a copy.
func (r *mcpPermRig) inTeamOfMembers(p mcpPerson) (team string) {
	r.t.Helper()
	team, copied := shared.NewID().String(), shared.NewID().String()
	roles := permission.SystemRoles()
	i := slices.IndexFunc(roles, func(s permission.SystemRole) bool { return s.Slug == "member" })
	r.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, $3, $3)`, team, r.tenantA.String(), "team-"+team)
	r.exec(`INSERT INTO roles (id, tenant_id, slug, name) VALUES ($1, $2, $3, $3)`, copied, r.tenantA.String(), "r"+copied)
	r.exec(`INSERT INTO role_permissions (role_id, permission_id) SELECT $1, permission_id FROM role_permissions WHERE role_id = $2`, copied, roles[i].ID)
	r.exec(`INSERT INTO group_role_bindings (tenant_id, group_id, role_id) VALUES ($1, $2, $3)`, r.tenantA.String(), team, copied)
	r.exec(`INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'member')`, team, p.id.String())
	return team
}

// A change that runs at once has the rights of its person at that moment, not
// the ones in the cache, whatever the kind of change, and also when the
// application calls it through change_with.
func TestMCP_AChangeAtOnceReadsTheRightsOfNow(t *testing.T) {
	r := newMCPRequestRig(t)
	r.membersVerify()
	r.exec(`UPDATE pentest_campaigns SET status = 'in_progress' WHERE id = $1`, r.campaign)
	try := func(t *testing.T, tool string, viaTeam, lowered, wrapped bool) {
		role := "member"
		if viaTeam {
			role = "viewer"
		}
		p := r.person(r.tenantA, r.slugA, role, mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
		lower := func() { r.viewerInTheDatabase(p) }
		if viaTeam {
			team := r.inTeamOfMembers(p)
			lower = func() {
				r.exec(`UPDATE group_members SET expires_at = now() - interval '1 second' WHERE group_id = $1 AND user_id = $2`, team, p.id.String())
			}
		}
		asset := r.seedAsset(r.tenantA)
		r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, p.id.String(), r.tenantA.String(), asset)
		r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, r.tenantA.String(), r.campaign, p.id.String())
		k := rightsKinds[tool](r, p, asset)
		was := k.state()
		if lowered {
			r.lowerBehindTheCache(p, lower)
		}
		name, args := tool, k.args
		if wrapped {
			name, args = "change_with", map[string]any{"tool": tool, "arguments": k.args}
		}
		_, out := r.appCall(p, name, args)
		asked, changed := strings.Contains(out, "confirmation_url"), k.state() != was
		if lowered && (asked || changed) {
			t.Errorf("a change the person may not make, asked %t, changed %t: %.600s", asked, changed, out)
		}
		if !lowered && (asked != alwaysAsked[tool] || changed == alwaysAsked[tool]) {
			t.Errorf("their own change, asked %t, changed %t: %.600s", asked, changed, out)
		}
	}
	for tool := range rightsKinds {
		for from, viaTeam := range map[string]bool{"their role": false, "a team": true} {
			for now, lowered := range map[string]bool{"still held": false, "ended": true} {
				for way, wrapped := range map[string]bool{"called": false, "through change_with": true} {
					t.Run(fmt.Sprintf("%s %s, rights of %s %s", tool, way, from, now), func(t *testing.T) { try(t, tool, viaTeam, lowered, wrapped) })
				}
			}
		}
	}
}

// The press runs with what its person may do then. Whoever lost the role, the
// sight of the record or the membership between the question and the press
// changes nothing, whatever the kind of change.
func TestMCP_APressAfterTheRightsShrankChangesNothing(t *testing.T) {
	r := newMCPRequestRig(t)
	r.membersVerify()
	r.setActs("ask_all", `{}`)
	r.exec(`UPDATE pentest_campaigns SET status = 'in_progress' WHERE id = $1`, r.campaign)
	// The owner changes the role, as on the members page.
	becomes := func(p mcpPerson, role string) {
		id := r.one(`SELECT id::text FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, p.id.String(), r.tenantA.String())
		if _, err := r.services.Tenant.UpdateMemberRole(t.Context(), id, tenantapp.UpdateMemberRoleInput{Role: role},
			auditapp.AuditContext{TenantID: r.tenantA.String(), ActorID: r.userA.String()}); err != nil {
			t.Fatal(err)
		}
	}
	unsee := func(p mcpPerson, asset string) {
		r.exec(`UPDATE findings SET assigned_to = $2 WHERE asset_id = $1`, asset, r.userA.String())
		r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, p.id.String(), asset)
		r.exec(`DELETE FROM pentest_campaign_members WHERE user_id = $1 AND campaign_id = $2`, p.id.String(), r.campaign)
	}
	const asAdmin, stillAdmin = "the reach of an administrator", "anything, as an administrator"
	losses := map[string]func(p mcpPerson, asset string){
		"role": func(p mcpPerson, _ string) { becomes(p, "viewer") },
		// The same change behind the server's back: the cache of permissions
		// still has the old role, and a press does not ask it.
		"role, with the old rights cached": func(p mcpPerson, _ string) {
			r.lowerBehindTheCache(p, func() { r.viewerInTheDatabase(p) })
		},
		"sight": unsee,
		// The asset is not given to them: only their role reads it, and the
		// connection follows it.
		asAdmin: func(p mcpPerson, asset string) {
			unsee(p, asset)
			becomes(p, "member")
		},
		stillAdmin: func(mcpPerson, string) {},
		"membership": func(p mcpPerson, _ string) {
			r.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, p.id.String(), r.tenantA.String())
			r.exec(`DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, p.id.String(), r.tenantA.String())
		},
		"": func(mcpPerson, string) {}, // nothing lost: it runs
	}
	for tool, kind := range rightsKinds {
		for lost, lose := range losses {
			t.Run(tool+" without "+lost, func(t *testing.T) {
				role := "member"
				if lost == asAdmin || lost == stillAdmin {
					role = "admin"
				}
				p := r.person(r.tenantA, r.slugA, role, mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
				asset := r.seedAsset(r.tenantA)
				if role == "admin" {
					r.exec(`UPDATE mcp_oauth_grants SET reach_follows_person = true WHERE user_id = $1`, p.id.String())
				} else {
					r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, p.id.String(), r.tenantA.String(), asset)
				}
				r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, r.tenantA.String(), r.campaign, p.id.String())
				k := kind(r, p, asset)
				out := r.act(p, tool, k.args)
				id, was := confirmationID(out), k.state()
				if id == "" {
					t.Fatalf("it did not ask: %.600s", out)
				}
				// The version is read before, as by a page that is open.
				_, page := r.call(p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+id, nil)
				var shown struct {
					Digest string `json:"digest"`
				}
				if err := json.Unmarshal([]byte(page), &shown); err != nil || shown.Digest == "" {
					t.Fatalf("the page: %v %.400s", err, page)
				}
				lose(p, asset)
				code, body := r.call(p.web, http.MethodPost, "/api/v1/mcp-access/confirmations/"+id+"/approve", map[string]any{"digest": shown.Digest})
				now := k.state()
				if lost == "" || lost == stillAdmin {
					if code != http.StatusOK || now == was {
						t.Fatalf("with all rights: %d %.600s (%s)", code, body, now)
					}
					return
				}
				if code < 400 || code >= 500 || now != was {
					t.Errorf("pressed: %d %.600s (%s, was %s)", code, body, now, was)
				}
				if out := r.act(p, tool, withConfirmation(k.args, id)); strings.Contains(out, `"status":"done"`) {
					t.Errorf("the application is told that it is done: %.600s", out)
				}
				if now = k.state(); now != was {
					t.Errorf("the later call changed it: %s, was %s", now, was)
				}
			})
		}
	}
}

// A new kind of change is tried in the test above as well.
func TestMCP_EveryChangeIsTriedWithFewerRights(t *testing.T) {
	r := newMCPRequestRig(t)
	r.membersVerify()
	r.handlers.MCP.ListEveryTool()
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	_, body := r.call(p.app, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{}})
	var list struct {
		Result struct {
			Tools []struct {
				Name        string
				Annotations struct{ ReadOnlyHint, DestructiveHint bool }
				InputSchema struct{ Properties map[string]any }
			}
		}
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, tool := range list.Result.Tools {
		// What a person confirms takes a confirmation_id; change_with only
		// passes such a call on.
		if _, asks := tool.InputSchema.Properties["confirmation_id"]; asks && !tool.Annotations.ReadOnlyHint && !tool.Annotations.DestructiveHint {
			listed[tool.Name] = true
			if rightsKinds[tool.Name] == nil {
				t.Errorf("%s is not in rightsKinds", tool.Name)
			}
		}
	}
	for name := range rightsKinds {
		if !listed[name] {
			t.Errorf("%s is not listed", name)
		}
	}
}
