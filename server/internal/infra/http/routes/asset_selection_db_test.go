package routes

// A rule that chooses assets (docs/specs/scan-asset-selection.md), over the
// real routes and repositories: the preview answers inside the caller's data
// scope and organization, and a resolution is made as a stored person.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const selectionPreviewPath = "/api/v1/assets/selection/preview"

type selHarness struct {
	*dsHarness
	svc *selectionapp.Service
}

func newSelHarness(t *testing.T) *selHarness {
	t.Helper()
	h := newDSHarness(t)
	s := &selHarness{dsHarness: h, svc: selectionapp.NewService(postgres.NewAssetRepository(&postgres.DB{DB: h.db}), h.enforcer)}
	h.exec(`UPDATE assets SET tags = ARRAY['env:prod'] WHERE tenant_id = $1`, h.tenant.String())
	return s
}

// add creates a tagged asset of tenant.
func (h *selHarness) add(tenant shared.ID, name, typ string, tags ...string) shared.ID {
	h.t.Helper()
	id := shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, tags) VALUES ($1, $2, $3, $4, string_to_array($5, ','))`,
		id.String(), tenant.String(), name, typ, strings.Join(tags, ","))
	return id
}

// otherTenant creates a second organization with an administrator.
func (h *selHarness) otherTenant() (tenant, user shared.ID) {
	h.t.Helper()
	tenant, user = shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant.String(), "sel-"+tenant.String())
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'sel')`, user.String(), user.String()+"@sel.test")
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`, user.String(), tenant.String())
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, user.String())
	})
	return tenant, user
}

func scanRule(filter string) string { return `{"v":1,"filter":` + filter + `}` }

const prodRule = `{"field":"tag","op":"in","value":["env:prod"]}`

func previewBody(rule string) map[string]any {
	return map[string]any{"purpose": "scan", "selection": json.RawMessage(rule)}
}

func (h *selHarness) preview(user shared.ID, admin bool, rule string) selectionapp.Preview {
	h.t.Helper()
	code, body := h.do(user, admin, http.MethodPost, selectionPreviewPath, previewBody(rule))
	if code != http.StatusOK {
		h.t.Fatalf("preview %s: status %d: %s", rule, code, body)
	}
	var p selectionapp.Preview
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *selHarness) sel(rule string) *selection.Selection {
	h.t.Helper()
	s, err := assetlist.ParseSelection([]byte(rule), selection.PurposeScan)
	if err != nil {
		h.t.Fatalf("parse %s: %v", rule, err)
	}
	return s
}

func (h *selHarness) resolve(tenant, user shared.ID, rule string) []string {
	h.t.Helper()
	m, err := h.svc.ResolveAs(context.Background(), tenant, user, h.sel(rule))
	if err != nil {
		h.t.Fatalf("resolve %s: %v", rule, err)
	}
	return memberNames(m)
}

func memberNames(m selectionapp.Members) []string {
	names := make([]string, 0, len(m.Assets))
	for _, a := range m.Assets {
		names = append(names, a.Name)
	}
	slices.Sort(names)
	return names
}

func wantNames(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

// R16: counts and samples hold only what the caller may see.
func TestSelectionPreview_InsideDataScope(t *testing.T) {
	h := newSelHarness(t)
	h.add(h.tenant, "dev.example.com", "domain", "env:dev")

	p := h.preview(h.owner, true, scanRule(prodRule))
	if p.Matched != 2 || len(p.Sample) != 2 || p.OverLimit || p.MatchedCapped || p.Limit != selectionapp.MaxTargets {
		t.Fatalf("owner: %+v", p)
	}
	p = h.preview(h.memberA, false, scanRule(prodRule))
	if p.Matched != 1 || len(p.Sample) != 1 || p.Sample[0].Name != dsMarkerAssetA || p.Sample[0].ID != h.assetA.String() || p.Sample[0].Type != "domain" {
		t.Fatalf("member with one asset: %+v", p)
	}
	p = h.preview(h.memberStrict, false, scanRule(prodRule))
	if p.Matched != 0 || p.Sample == nil || len(p.Sample) != 0 {
		t.Fatalf("member without assets: %+v", p)
	}
	// Nothing about the asset leaks through a negation either.
	p = h.preview(h.memberA, false, scanRule(`{"not":{"field":"name","op":"in","value":["`+dsMarkerAssetA+`"]}}`))
	if p.Matched != 0 {
		t.Fatalf("negation reaches outside the data scope: %+v", p)
	}
}

// R2, R16: another organization's assets are never counted, and its ids are
// answered like ids that do not exist.
func TestSelectionPreview_OtherOrganization(t *testing.T) {
	h := newSelHarness(t)
	other, otherUser := h.otherTenant()
	h.add(other, "other.example.org", "domain", "env:prod")
	unit := shared.NewID()
	h.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'Other unit')`, unit.String(), other.String())

	if p := h.preview(h.owner, true, scanRule(prodRule)); p.Matched != 2 {
		t.Fatalf("counted another organization: %+v", p)
	}
	ask := func(field string, id shared.ID) string {
		code, body := h.do(h.owner, true, http.MethodPost, selectionPreviewPath,
			previewBody(scanRule(`{"field":"`+field+`","op":"in","value":["`+id.String()+`"]}`)))
		if code != http.StatusBadRequest {
			t.Fatalf("%s %s: status %d: %s", field, id, code, body)
		}
		var e struct {
			Code    string `json:"code"`
			Details any    `json:"details"`
		}
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(e.Code, e.Details)
	}
	if foreign, unknown := ask("business_unit", unit), ask("business_unit", shared.NewID()); foreign != unknown {
		t.Fatalf("a foreign business unit is told apart from an unknown one:\n%s\n%s", foreign, unknown)
	}
	if foreign, unknown := ask("owner", otherUser), ask("owner", shared.NewID()); foreign != unknown {
		t.Fatalf("a foreign owner is told apart from an unknown one:\n%s\n%s", foreign, unknown)
	}
}

// R2: a bad rule is a 400 that names the field and never the value.
func TestSelectionPreview_BadRules(t *testing.T) {
	h := newSelHarness(t)
	const secret = "zz-secret-zz"
	for name, body := range map[string]any{
		"no condition":    previewBody(`{"v":1,"filter":{}}`),
		"other field":     previewBody(scanRule(`{"field":"last_seen","op":"gte","value":"2026-01-01"}`)),
		"unknown field":   previewBody(scanRule(`{"field":"nonsense","op":"in","value":["` + secret + `"]}`)),
		"search text":     previewBody(`{"v":1,"filter":{"tag":["x"]},"q":"` + secret + `"}`),
		"no selection":    map[string]any{"purpose": "scan"},
		"no purpose":      map[string]any{"selection": json.RawMessage(scanRule(prodRule))},
		"unknown purpose": map[string]any{"purpose": secret, "selection": json.RawMessage(scanRule(prodRule))},
		"unknown key":     map[string]any{"purpose": "scan", "selection": json.RawMessage(scanRule(prodRule)), "as_user": h.owner.String()},
	} {
		t.Run(name, func(t *testing.T) {
			code, out := h.do(h.owner, true, http.MethodPost, selectionPreviewPath, body)
			if code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", code, out)
			}
			if strings.Contains(out, secret) {
				t.Fatalf("the answer repeats the value: %s", out)
			}
		})
	}
}

// Scenario "No access to assets".
func TestSelectionPreview_NeedsAssetsRead(t *testing.T) {
	h := newSelHarness(t)
	b, err := json.Marshal(previewBody(scanRule(prodRule)))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, h.srv.URL+selectionPreviewPath, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test-User", h.memberA.String())
	req.Header.Set("X-Test-Perms", permission.ScansWrite.String())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d: %s", resp.StatusCode, out)
	}
}

// R7, R16: what the preview says about scope: archived, excluded and not-ours
// assets are out of scope, an uncovered name is not covered, and an internal
// asset is neither.
func TestSelectionPreview_ScopeNumbers(t *testing.T) {
	h := newSelHarness(t)
	tid := h.tenant.String()
	h.exec(`INSERT INTO scope_targets (id, tenant_id, target_type, pattern, status, origin) VALUES ($1, $2, 'domain', '*.in.example.com', 'active', 'manual')`,
		shared.NewID().String(), tid)
	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at) VALUES ($1, 'domain', 'no.in.example.com', 'fragile', 'active', now())`, tid)
	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at, expires_at) VALUES ($1, 'domain', 'was.in.example.com', 'over', 'active', now(), now() - interval '1 day')`, tid)
	h.add(h.tenant, "yes.in.example.com", "subdomain", "sel")
	h.add(h.tenant, "was.in.example.com", "subdomain", "sel")
	h.add(h.tenant, "no.in.example.com", "subdomain", "sel")
	old := h.add(h.tenant, "old.in.example.com", "subdomain", "sel")
	h.exec(`UPDATE assets SET status = 'archived' WHERE id = $1`, old.String())
	notOurs := h.add(h.tenant, "theirs.in.example.com", "subdomain", "sel")
	h.exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence, decided_by, decided_at) VALUES ($1, $2, 'rejected', 100, $3, now())
		ON CONFLICT (asset_id) DO UPDATE SET state = 'rejected'`, notOurs.String(), tid, h.owner.String())
	h.add(h.tenant, "elsewhere.example.net", "domain", "sel")
	h.add(h.tenant, "10.1.2.3", "ip_address", "sel")

	p := h.preview(h.owner, true, scanRule(`{"field":"tag","op":"in","value":["sel"]}`))
	if p.Matched != 7 || p.OutOfScope != 3 || p.NotCovered != 1 {
		t.Fatalf("matched %d, out of scope %d, not covered %d; want 7, 3, 1", p.Matched, p.OutOfScope, p.NotCovered)
	}
	// The list a person checks holds what may be scanned.
	var names []string
	for _, a := range p.Sample {
		names = append(names, a.Name)
	}
	slices.Sort(names)
	wantNames(t, "sample", names, "10.1.2.3", "elsewhere.example.net", "was.in.example.com", "yes.in.example.com")
}

// R5: resolved as the stored person, in the data scope they hold now.
func TestSelectionResolve_AsTheOwner(t *testing.T) {
	h := newSelHarness(t)
	rule := scanRule(prodRule)
	wantNames(t, "organization owner", h.resolve(h.tenant, h.owner, rule), dsMarkerAssetA, dsMarkerAssetB)
	wantNames(t, "member", h.resolve(h.tenant, h.memberA, rule), dsMarkerAssetA)
	wantNames(t, "member without assets", h.resolve(h.tenant, h.memberStrict, rule))
	wantNames(t, "full data role", h.resolve(h.tenant, h.memberFull, rule), dsMarkerAssetA, dsMarkerAssetB)

	// Access that shrinks is followed by the next resolution.
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, h.memberA.String())
	wantNames(t, "member who lost access", h.resolve(h.tenant, h.memberA, rule))

	// Nobody is not "everything".
	if m, err := h.svc.ResolveAs(context.Background(), h.tenant, shared.ID{}, h.sel(rule)); err == nil {
		t.Fatalf("resolved for nobody: %v", memberNames(m))
	}
	// A person of another organization sees nothing here.
	other, otherUser := h.otherTenant()
	h.add(other, "other.example.org", "domain", "env:prod")
	if m, err := h.svc.ResolveAs(context.Background(), h.tenant, otherUser, h.sel(rule)); err == nil && len(m.Assets) > 0 {
		t.Fatalf("resolved for an outsider: %v", memberNames(m))
	}
	wantNames(t, "the other organization", h.resolve(other, otherUser, rule), "other.example.org")
}

// R3, scenario "Living rule".
func TestSelectionResolve_FollowsTheInventory(t *testing.T) {
	h := newSelHarness(t)
	rule := scanRule(`{"all":[` + prodRule + `,{"field":"tag","op":"not_in","value":["decommissioned"]}]}`)
	h.add(h.tenant, "new.example.com", "domain", "env:prod")
	h.add(h.tenant, "gone.example.com", "domain", "env:prod", "decommissioned")
	h.exec(`UPDATE assets SET tags = '{}' WHERE id = $1`, h.assetB.String())
	wantNames(t, "after the change", h.resolve(h.tenant, h.owner, rule), dsMarkerAssetA, "new.example.com")
}

// R7: archived matches are counted, deleted ones do not exist; an excluded one
// is returned, because the scan's gate decides it and says why.
func TestSelectionResolve_ArchivedAndExcluded(t *testing.T) {
	h := newSelHarness(t)
	h.exec(`UPDATE assets SET status = 'archived' WHERE id = $1`, h.assetB.String())
	gone := h.add(h.tenant, "deleted.example.com", "domain", "env:prod")
	h.exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, gone.String())
	h.add(h.tenant, "no.example.com", "domain", "env:prod")
	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at) VALUES ($1, 'domain', 'no.example.com', 'fragile', 'active', now())`, h.tenant.String())

	m, err := h.svc.ResolveAs(context.Background(), h.tenant, h.owner, h.sel(scanRule(prodRule)))
	if err != nil {
		t.Fatal(err)
	}
	wantNames(t, "members", memberNames(m), dsMarkerAssetA, "no.example.com")
	if m.Archived != 1 {
		t.Fatalf("archived %d, want 1", m.Archived)
	}
}

// The gate tests exclusions against every value that names an asset, so a
// member carries its addresses.
func TestSelectionResolve_CarriesTheMatchValues(t *testing.T) {
	h := newSelHarness(t)
	h.exec(`UPDATE assets SET properties = '{"ip_addresses":["192.0.2.7"],"secret_note":"x"}', sub_type = 'root' WHERE id = $1`, h.assetA.String())
	m, err := h.svc.ResolveAs(context.Background(), h.tenant, h.memberA, h.sel(scanRule(prodRule)))
	if err != nil || len(m.Assets) != 1 {
		t.Fatalf("%v %v", memberNames(m), err)
	}
	a := m.Assets[0]
	if a.ID != h.assetA || a.Type != "domain" || a.Properties["ip_addresses"] == nil {
		t.Fatalf("member %+v", a)
	}
	if _, leaked := a.Properties["secret_note"]; leaked {
		t.Fatal("a property the gate does not read left the database")
	}
}

// R11, scenario "Broken rule": a rule that names a record which is gone is
// refused, never read as "no condition".
func TestSelectionResolve_MissingReference(t *testing.T) {
	h := newSelHarness(t)
	unit := shared.NewID()
	h.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'Lab')`, unit.String(), h.tenant.String())
	rule := scanRule(`{"not":{"field":"business_unit","op":"in","value":["` + unit.String() + `"]}}`)
	wantNames(t, "while the unit exists", h.resolve(h.tenant, h.owner, rule), dsMarkerAssetA, dsMarkerAssetB)

	h.exec(`DELETE FROM business_units WHERE id = $1`, unit.String())
	m, err := h.svc.ResolveAs(context.Background(), h.tenant, h.owner, h.sel(rule))
	wantSelectionCode(t, err, selectionapp.CodeInvalid)
	if len(m.Assets) != 0 {
		t.Fatalf("a broken rule matched %v", memberNames(m))
	}
	// A team that owns assets is a valid owner; an owner who left is not.
	team := shared.NewID()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, team.String(), h.tenant.String(), "sel-"+team.String()[:8])
	h.exec(`INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`, h.assetA.String(), team.String())
	byOwner := func(id shared.ID) string {
		return scanRule(`{"field":"owner","op":"in","value":["` + id.String() + `"]}`)
	}
	wantNames(t, "owned by the team", h.resolve(h.tenant, h.owner, byOwner(team)), dsMarkerAssetA)
	_, err = h.svc.ResolveAs(context.Background(), h.tenant, h.owner, h.sel(byOwner(shared.NewID())))
	wantSelectionCode(t, err, selectionapp.CodeInvalid)
}

func wantSelectionCode(t *testing.T, err error, code string) {
	t.Helper()
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code != code {
		t.Fatalf("error %v, want code %s", err, code)
	}
}

// R10: a rule is not resolved for a person who no longer has access: not with
// nothing, and above all not with everything. Every case resolves first, so a
// refusal can only come from the change. The roles are looked up as production
// does.
func TestSelectionResolve_PersonWithoutAccess(t *testing.T) {
	const removeRoles = `DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2`
	changes := map[string][]string{
		"left the organization": {removeRoles, `DELETE FROM tenant_members WHERE tenant_id = $1 AND user_id = $2`},
		"suspended":             {`UPDATE tenant_members SET status = 'suspended', suspended_at = now() WHERE tenant_id = $1 AND user_id = $2`},
		"offboarded":            {`UPDATE tenant_members SET status = 'offboarded' WHERE tenant_id = $1 AND user_id = $2`},
		"membership expired":    {`UPDATE tenant_members SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1 AND user_id = $2`},
		"account deactivated":   {`UPDATE users SET status = 'inactive' WHERE id = $2 AND $1::uuid IS NOT NULL`},
		"lost every role":       {removeRoles},
		"role without assets": {removeRoles,
			`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ($2, $1, 'na-' || gen_random_uuid(), 'na ' || gen_random_uuid(), 10)`,
			`INSERT INTO role_permissions (role_id, permission_id) SELECT $2, 'findings:read' WHERE $1::uuid IS NOT NULL`,
			`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($2, $1, $2)`},
	}
	for change, statements := range changes {
		t.Run(change, func(t *testing.T) {
			h := newSelHarness(t)
			members := postgres.NewTenantRepository(&postgres.DB{DB: h.db})
			h.enforcer.SetAdminLookup(datascope.MembershipAdminLookup(members))
			h.enforcer.SetOwnerLookup(datascope.MembershipOwnerLookup(members))
			rule := scanRule(prodRule)
			// The organization's owner cannot leave without a successor, so an
			// administrator stands for the people who see everything by role.
			admin := h.memberFree
			h.exec(removeRoles, h.tenant.String(), admin.String())
			h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($2, $1, '00000000-0000-0000-0000-000000000002')`, h.tenant.String(), admin.String())
			for who, person := range map[string]struct {
				id   shared.ID
				sees []string
			}{
				"administrator":    {admin, []string{dsMarkerAssetA, dsMarkerAssetB}},
				"full data role":   {h.memberFull, []string{dsMarkerAssetA, dsMarkerAssetB}},
				"member of a team": {h.memberA, []string{dsMarkerAssetA}},
			} {
				wantNames(t, who+" before", h.resolve(h.tenant, person.id, rule), person.sees...)
				for _, q := range statements {
					h.exec(q, h.tenant.String(), person.id.String())
				}
				m, err := h.svc.ResolveAs(context.Background(), h.tenant, person.id, h.sel(rule))
				if err == nil {
					t.Errorf("%s, %s: resolved %v without an error", who, change, memberNames(m))
				} else {
					wantSelectionCode(t, err, selectionapp.CodeNoAccess)
				}
				if len(m.Assets) != 0 || m.Archived != 0 {
					t.Errorf("%s, %s: an error with %d assets", who, change, len(m.Assets))
				}
			}
		})
	}
}
