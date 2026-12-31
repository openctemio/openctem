package unit

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/authzdoc"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// The nine renamed AI permissions, {old, new}, written out here on purpose: the
// tests say what the server must do, not what its table says.
var renamedAI = [][2]string{
	{"ai_triage:trigger", "ai:work:assign"},
	{"ai_work:take", "ai:work:assign_own"},
	{"ai_triage:read", "ai:runs:read"},
	{"ai_knowledge:read", "ai:knowledge:read"},
	{"ai_knowledge:manage", "ai:knowledge:manage"},
	{"ai_settings:read", "ai:settings:read"},
	{"ai_settings:limit", "ai:settings:limit"},
	{"ai_access:manage", "ai:access:manage"},
	{"ai_connections:manage", "ai:connections:manage"},
}

// spell returns list with the renamed permissions written the old way (0), the
// new way (1) or alternating, starting old (2).
func spell(list []string, how int) []string {
	out := slices.Clone(list)
	n := 0
	for i, p := range out {
		for _, pair := range renamedAI {
			if p == pair[0] || p == pair[1] {
				side := how
				if how == 2 {
					side = n % 2
					n++
				}
				out[i] = pair[side]
			}
		}
	}
	return out
}

func gateAllows(held []string, g authzdoc.Route) bool {
	ctx := context.WithValue(context.Background(), middleware.FetchedPermissionsKey, held)
	for _, p := range g.Permissions {
		if !middleware.HasPermission(ctx, p) {
			return false
		}
	}
	for _, any := range g.AnyOf {
		if !slices.ContainsFunc(any, func(p string) bool { return middleware.HasPermission(ctx, p) }) {
			return false
		}
	}
	return true
}

// The golden table was written by the release before the rename, with the old
// names: who passes which AI route. The answers are the same whether a role
// holds the old names, the new ones or both.
func TestRenamedAI_RightsUnchanged(t *testing.T) {
	routes, err := authzdoc.ParseRoutes("../..")
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]authzdoc.Route{}
	for _, r := range routes {
		byKey[r.Key()] = r
	}
	subjects := map[string][]string{}
	for _, r := range permission.SystemRoles() {
		subjects["role:"+r.Slug] = permission.ToStrings(r.Permissions)
	}
	for _, tpl := range permission.RoleTemplates() {
		subjects["template:"+tpl.ID] = permission.ToStrings(tpl.Permissions)
	}
	for _, pair := range renamedAI {
		for name, p := range oneRightSubjects {
			if p == pair[0] {
				subjects["only:"+name] = []string{p}
			}
		}
	}

	f, err := os.Open("testdata/renamed_ai_rights.golden")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	rows := 0
	for sc.Scan() {
		col := strings.Split(sc.Text(), "\t")
		subject, key, want := col[0], col[1], col[2] == "yes"
		route, ok := byKey[key]
		if !ok {
			t.Fatalf("route %s is gone", key)
		}
		held, ok := subjects[subject]
		if !ok {
			t.Fatalf("subject %s is gone", subject)
		}
		for how, label := range []string{"old names", "new names", "mixed"} {
			r := role.Reconstruct(role.NewID(), nil, "s", "s", "", false, 0, false, spell(held, how), timeZero, timeZero, nil)
			if got := gateAllows(r.Permissions(), route); got != want {
				t.Errorf("%s on %s with %s: allowed=%v, before the rename %v", subject, key, label, got, want)
			}
		}
		rows++
	}
	if rows < 3000 {
		t.Fatalf("only %d rows read", rows)
	}
}

// A role created from a template before the rename shows no difference from it.
func TestRenamedAI_BuiltInRolesAndTemplates(t *testing.T) {
	for _, tpl := range permission.RoleTemplates() {
		for how, label := range []string{"old names", "new names"} {
			d := permission.DiffTemplate(spell(permission.ToStrings(tpl.Permissions), how), tpl)
			if len(d.Added) != 0 || len(d.Removed) != 0 {
				t.Errorf("template %s recorded with %s: added %v, removed %v", tpl.ID, label, d.Added, d.Removed)
			}
		}
		for _, p := range permission.ToStrings(tpl.Permissions) {
			for _, pair := range renamedAI {
				if p == pair[0] {
					t.Errorf("template %s still offers %s", tpl.ID, p)
				}
			}
		}
	}
	// An update that removes a renamed permission removes it however the role
	// spells it.
	for _, pair := range renamedAI {
		d := permission.TemplateDiff{Removed: []string{pair[1]}}
		if got := permission.ApplyTemplateDiff([]string{pair[0], "assets:read"}, d); !slices.Equal(got, []string{"assets:read"}) {
			t.Errorf("removing %s from a role that holds %s left %v", pair[1], pair[0], got)
		}
	}
}

// The AI account never holds an AI permission except reading runs, whatever it
// is called and whatever is added later.
func TestRenamedAI_AgentDeniesPrefix(t *testing.T) {
	for _, pair := range renamedAI {
		for _, p := range pair {
			want := pair[1] != "ai:runs:read"
			if got := aianalysis.Denied(p); got != want {
				t.Errorf("Denied(%s) = %v, want %v", p, got, want)
			}
		}
	}
	for _, p := range []string{"ai:x:read", "ai:runs:write", "ai:work:read"} {
		if !aianalysis.Denied(p) {
			t.Errorf("Denied(%s) = false", p)
		}
	}
}

// renamedRoleRepo is ceilingRepo for an edit, which lists the role's holders.
type renamedRoleRepo struct{ *ceilingRepo }

func (renamedRoleRepo) ListRoleHolderIDs(context.Context, role.ID, role.ID) ([]role.ID, error) {
	return nil, nil
}

// Every check answers the same for both names of a right.
func TestRenamedAI_SameAnswerEverywhere(t *testing.T) {
	ctx := context.Background()
	for _, pair := range renamedAI {
		old, now := pair[0], pair[1]
		if a, b := permission.PersonOnly(old), permission.PersonOnly(now); a != b {
			t.Errorf("person only: %s %v, %s %v", old, a, now, b)
		}
		if a, b := permission.IsPrivilegedRole([]string{old}, false), permission.IsPrivilegedRole([]string{now}, false); a != b {
			t.Errorf("privileged: %s %v, %s %v", old, a, now, b)
		}
		if a, b := permission.IsAboveMember([]string{old}, false), permission.IsAboveMember([]string{now}, false); a != b {
			t.Errorf("above member: %s %v, %s %v", old, a, now, b)
		}
		for _, p := range pair {
			parsed, ok := permission.ParsePermission(p)
			if !ok || parsed.String() != now {
				t.Errorf("ParsePermission(%s) = %q, %v", p, parsed, ok)
			}
		}

		// Holding one name, a person may put the other into a role; both
		// names in one request count once.
		for _, held := range pair {
			for _, asked := range [][]string{{old}, {now}, {old, now}} {
				tenantID, actor := role.NewID(), role.NewID()
				mine := role.New(tenantID, "mine", "Mine", "", 10, false, []string{held}, actor)
				repo := newCeilingRepo(mine)
				repo.sets[actor.String()] = []role.ID{mine.ID()}
				perms := &mockPermissionRepo{validResult: true}
				svc := accesscontrol.NewRoleService(renamedRoleRepo{repo}, perms, logger.NewNop())
				got, err := svc.CreateRole(ctx, accesscontrol.CreateRoleInput{
					TenantID: tenantID.String(), Slug: "new-role", Name: "New", Permissions: asked,
				}, actor.String(), audit.AuditContext{ActorID: actor.String()})
				if err != nil {
					t.Errorf("holding %s, create with %v: %v", held, asked, err)
					continue
				}
				if !slices.Equal(got.Permissions(), []string{now}) {
					t.Errorf("holding %s, create with %v: role carries %v", held, asked, got.Permissions())
				}
				list := slices.Clone(asked)
				up, err := svc.UpdateRole(ctx, tenantID.String(), got.ID().String(),
					accesscontrol.UpdateRoleInput{Permissions: list}, audit.AuditContext{ActorID: actor.String()})
				if err != nil {
					t.Errorf("holding %s, update with %v: %v", held, asked, err)
				} else if !slices.Equal(up.Permissions(), []string{now}) {
					t.Errorf("holding %s, update with %v: role carries %v", held, asked, up.Permissions())
				}
			}
		}
	}
}

// Without the right, neither name may be handed out.
func TestRenamedAI_NeitherNameEscalates(t *testing.T) {
	for _, pair := range renamedAI {
		for _, asked := range pair {
			tenantID, actor := role.NewID(), role.NewID()
			mine := role.New(tenantID, "mine", "Mine", "", 10, false, []string{"team:roles:write"}, actor)
			repo := newCeilingRepo(mine)
			repo.sets[actor.String()] = []role.ID{mine.ID()}
			svc := accesscontrol.NewRoleService(renamedRoleRepo{repo}, &mockPermissionRepo{validResult: true}, logger.NewNop())
			if _, err := svc.CreateRole(context.Background(), accesscontrol.CreateRoleInput{
				TenantID: tenantID.String(), Slug: "new-role", Name: "New", Permissions: []string{asked},
			}, actor.String(), audit.AuditContext{ActorID: actor.String()}); err == nil {
				t.Errorf("created a role with %s without holding it", asked)
			}
		}
	}
}

func TestRenamedAI_RevokeRemovesBothSpellings(t *testing.T) {
	for _, pair := range renamedAI {
		for _, drop := range pair {
			r := role.Reconstruct(role.NewID(), nil, "s", "s", "", false, 0, false,
				[]string{pair[0], pair[1], "assets:read"}, timeZero, timeZero, nil)
			if err := r.RemovePermission(drop); err != nil {
				t.Fatalf("remove %s: %v", drop, err)
			}
			for _, name := range pair {
				if r.HasPermission(name) {
					t.Errorf("after removing %s the role still has %s", drop, name)
				}
				if gateAllows(r.Permissions(), authzdoc.Route{Gate: authzdoc.Gate{Permissions: []string{name}}}) {
					t.Errorf("after removing %s a route asking %s still opens", drop, name)
				}
			}
		}
	}
}

// A token made before the rename keeps working, and one made after it answers a
// caller that asks by the old name.
func TestRenamedAI_Token(t *testing.T) {
	for _, pair := range renamedAI {
		for _, held := range pair {
			for _, asked := range pair {
				c := &jwt.Claims{Permissions: []string{held}}
				if !c.HasPermission(asked) {
					t.Errorf("token with %s refuses %s", held, asked)
				}
				ctx := context.WithValue(context.Background(), middleware.PermissionsKey, []string{held})
				if !middleware.HasPermission(ctx, asked) {
					t.Errorf("request with %s refuses %s", held, asked)
				}
			}
		}
	}
}

func TestRenamedAI_APIKey(t *testing.T) {
	// A key with the read scope, minted with either name, keeps working while
	// its holder has the right under either name, and loses it with the holder.
	for _, scope := range renamedAI[2] {
		for _, held := range renamedAI[2] {
			svc := newTestAPIKeyService(newMockAPIKeyRepo())
			holder := &fakeHolder{perms: []string{held}}
			svc.SetHolderPermissions(holder)
			raw := mintForHolder(t, svc, shared.NewID().String(), scope)
			key, perms, err := svc.AuthenticateWithPermissions(context.Background(), raw, "")
			if err != nil {
				t.Fatalf("authenticate: %v", err)
			}
			if !slices.Equal(perms, []string{"ai:runs:read"}) || !slices.Equal(key.Scopes(), []string{"ai:runs:read"}) {
				t.Errorf("scope %s, holder %s: key carries %v, scopes %v", scope, held, perms, key.Scopes())
			}
			holder.perms = []string{"assets:read"}
			if _, perms, _ = svc.AuthenticateWithPermissions(context.Background(), raw, ""); len(perms) != 0 {
				t.Errorf("holder lost the right, key still carries %v", perms)
			}
		}
	}
	// Both names in one request are one scope, and neither name of a
	// person-only right reaches a key.
	svc := newTestAPIKeyService(newMockAPIKeyRepo())
	created, err := svc.Create(context.Background(), apikey.CreateInput{
		TenantID: shared.NewID().String(), UserID: shared.NewID().String(), Name: "both",
		Scopes: []string{"ai_triage:read", "ai:runs:read"}, ExpiresInDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := created.Key.Scopes(); !slices.Equal(got, []string{"ai:runs:read"}) {
		t.Errorf("both names stored as %v", got)
	}
	for _, pair := range renamedAI {
		if !permission.PersonOnly(pair[0]) {
			continue
		}
		for _, scope := range pair {
			if _, err := svc.Create(context.Background(), apikey.CreateInput{
				TenantID: shared.NewID().String(), UserID: shared.NewID().String(), Name: "person-" + shared.NewID().String()[28:],
				Scopes: []string{scope}, ExpiresInDays: 30,
			}); err == nil {
				t.Errorf("a key was given the person-only scope %s", scope)
			}
		}
	}
}

// The web of the release before still sends and compares the old names: it
// creates a role with them and finds them in its own permissions.
func TestRenamedAI_MyPermissionsListsBoth(t *testing.T) {
	svc, repo, perms := newTestRoleService()
	perms.validResult = true
	var all, want []string
	for _, pair := range renamedAI {
		all = append(all, pair[0])
		want = append(want, pair[0], pair[1])
	}
	all = append(all, "assets:read")
	want = append(want, "assets:read")
	repo.userPermissions = all

	h := handler.NewRoleHandler(svc, validator.New(), logger.NewNop())
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, shared.NewID().String())
	ctx = context.WithValue(ctx, middleware.LocalUserKey, localUserForTest(t))
	rec := httptest.NewRecorder()
	h.GetMyPermissions(rec, httptest.NewRequest(http.MethodGet, "/api/v1/me/permissions", nil).WithContext(ctx))
	var body struct {
		Permissions []string `json:"permissions"`
		Count       int      `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body.String(), err)
	}
	got := slices.Clone(body.Permissions)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || body.Count != len(want) {
		t.Errorf("permissions = %v (count %d), want %v", got, body.Count, want)
	}
}
