package unit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A template that is no longer offered starts no new role: the refusal names
// what to use instead. A role made from it earlier keeps its permissions and
// says so.
func TestRoleTemplate_RetiredTemplateStartsNoRole(t *testing.T) {
	ctx := context.Background()
	svc, repo, tid, owner, _ := templateService(t)
	before := len(repo.roles)
	for id, replacedBy := range map[string]string{"bounty-triager": "security-analyst", "remediation-owner": "fixer"} {
		tpl, _ := permission.RoleTemplateByID(id)
		instead := permission.ReplacementName(tpl)
		if tpl.ReplacedBy != replacedBy || instead == "" {
			t.Fatalf("%s is replaced by %q %q, want %s", id, tpl.ReplacedBy, instead, replacedBy)
		}
		_, err := svc.CreateRole(ctx, accesscontrol.CreateRoleInput{
			TenantID: tid.String(), Slug: "new-" + id, Name: "New", Permissions: []string{string(permission.FindingsRead)}, TemplateID: id,
		}, owner.String(), audit.AuditContext{ActorID: owner.String()})
		if !errors.Is(err, accesscontrol.ErrTemplateNotOffered) || !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v, want not offered", id, err)
		} else if !strings.Contains(err.Error(), instead) {
			t.Errorf("%s: %q does not name %s", id, err, instead)
		}
	}
	if len(repo.roles) != before {
		t.Errorf("a refused role was stored")
	}

	tpl, _ := permission.RoleTemplateByID("bounty-triager")
	perms := permission.ToStrings(tpl.Permissions)
	r := role.New(tid, "triage", "Triage", "", 10, false, perms, owner)
	r.SetTemplate(&role.TemplateOrigin{ID: tpl.ID, Version: tpl.Version, Permissions: perms})
	repo.roles[r.ID().String()] = r
	got, st, err := svc.RoleTemplateStatus(ctx, tid.String(), r.ID().String())
	if err != nil || st == nil {
		t.Fatal(st, err)
	}
	if st.Offered || st.ReplacedBy != "security-analyst" || st.Retired || st.UpdateAvailable {
		t.Errorf("status = %+v", st)
	}
	if !slices.Equal(got.Permissions(), perms) {
		t.Errorf("the role lost permissions")
	}

	// An offered template says so, and an unknown one is unknown.
	r.SetTemplate(&role.TemplateOrigin{ID: "risk-approver", Version: 2, Permissions: perms})
	if st := accesscontrol.TemplateStatusOf(r); !st.Offered || st.ReplacedBy != "" {
		t.Errorf("offered template: %+v", st)
	}
	_, err = svc.CreateRole(ctx, accesscontrol.CreateRoleInput{TenantID: tid.String(), Slug: "x", Name: "X", TemplateID: "never-was"},
		owner.String(), audit.AuditContext{ActorID: owner.String()})
	if !errors.Is(err, shared.ErrValidation) || errors.Is(err, accesscontrol.ErrTemplateNotOffered) {
		t.Errorf("unknown template: %v", err)
	}
}

// templatesBefore are the versions roles took before the templates grew, and
// what each template gained since.
var templatesBefore = map[string]struct {
	version int
	added   []string
}{
	"security-analyst": {7, []string{
		"attack_surface:programs:read", "ctem:attacker_profiles:read", "ctem:attacker_profiles:write",
		"findings:credentials:write", "findings:remediation:write", "threat_intel:write",
	}},
	"vulnerability-manager": {5, []string{
		"ai:runs:read", "ai:work:assign", "ai:work:assign_own", "assets:write", "attack_surface:programs:read",
		"ctem:attacker_profiles:read", "ctem:attacker_profiles:write", "ctem:cycles:write",
		"findings:credentials:read", "findings:credentials:write", "scans:ci:runs:read", "team:groups:read", "threat_intel:write",
	}},
	"appsec-engineer": {4, []string{"findings:bulk_update", "findings:exposures:triage", "findings:remediation:write"}},
	"validation-engineer": {4, []string{
		"ctem:attacker_profiles:write", "ctem:cycles:read", "pentest:checklists:manage", "reports:read",
	}},
}

// A new version changes no role: it is offered with exactly what was added.
// Applying it keeps what was removed by hand, and is bounded by the editor.
func TestRoleTemplate_NewVersionIsOfferedNotGiven(t *testing.T) {
	ctx := context.Background()
	svc, repo, tid, owner, manager := templateService(t)
	for id, was := range templatesBefore {
		tpl, _ := permission.RoleTemplateByID(id)
		older := slices.DeleteFunc(permission.ToStrings(tpl.Permissions), func(p string) bool { return slices.Contains(was.added, p) })
		trimmed := slices.DeleteFunc(slices.Clone(older), func(p string) bool { return p == string(permission.ComponentsRead) })
		r := role.New(tid, id, id, "", 10, false, trimmed, owner)
		r.SetTemplate(&role.TemplateOrigin{ID: id, Version: was.version, Permissions: older})
		repo.roles[r.ID().String()] = r

		got, st, err := svc.RoleTemplateStatus(ctx, tid.String(), r.ID().String())
		if err != nil || st == nil {
			t.Fatal(st, err)
		}
		added := slices.Clone(st.Diff.Added)
		slices.Sort(added)
		if !st.UpdateAvailable || !slices.Equal(added, was.added) || len(st.Diff.Removed) != 0 {
			t.Errorf("%s: offer = %+v, want %v", id, st, was.added)
			continue
		}
		if !slices.Equal(got.Permissions(), trimmed) {
			t.Errorf("%s: the role changed by itself", id)
		}
		if _, err := svc.ApplyTemplateUpdate(ctx, tid.String(), r.ID().String(), tpl.Version,
			audit.AuditContext{ActorID: manager.String()}); !errors.Is(err, shared.ErrForbidden) {
			t.Errorf("%s: a manager without these permissions applies it: %v", id, err)
		}
		if got, _ := svc.GetRole(ctx, tid.String(), r.ID().String()); !slices.Equal(got.Permissions(), trimmed) {
			t.Errorf("%s: a refused update changed the role", id)
		}
		done, err := svc.ApplyTemplateUpdate(ctx, tid.String(), r.ID().String(), tpl.Version, audit.AuditContext{ActorID: owner.String()})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		for _, p := range append(slices.Clone(trimmed), was.added...) {
			if !slices.Contains(done.Permissions(), p) {
				t.Errorf("%s: %s missing after the update", id, p)
			}
		}
		if slices.Contains(done.Permissions(), string(permission.ComponentsRead)) {
			t.Errorf("%s: the update gave back what was removed by hand", id)
		}
	}
}
