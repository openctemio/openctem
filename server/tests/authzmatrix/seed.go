//go:build authzmatrix

package authzmatrix

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Custom roles every fully seeded tenant gets, besides one role per
// built-in template.
var customRoles = []struct {
	slug     string
	fullData bool
	perms    []string
}{
	// Read-only on assets and findings; no data scope bypass.
	{"narrow-readonly", false, []string{"assets:read", "findings:read", "dashboard:read"}},
	// Writes findings but may not approve anything (four-eyes candidates).
	// It also mints the narrow API keys (members cannot).
	{"writer-no-approve", false, []string{"assets:read", "assets:write", "findings:read", "findings:write",
		"findings:comment", "findings:status", "findings:assign", "dashboard:read",
		"integrations:api_keys:read", "integrations:api_keys:write"}},
}

// nearAdminPerms is every permission an owner may put in a custom role.
func nearAdminPerms() []string {
	all := permission.AllPermissions()
	out := make([]string, 0, len(all))
	for _, p := range all {
		if permission.IsAdminOnly(string(p)) {
			continue
		}
		out = append(out, string(p))
	}
	return out
}

func toSet(ps []string) map[string]bool {
	m := map[string]bool{}
	for _, p := range ps {
		m[p] = true
	}
	return m
}

func union(a, b map[string]bool) map[string]bool {
	m := map[string]bool{}
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return m
}

// seedResources creates the tenant data the matrix points at.
func (w *world) seedResources(t testing.TB, ten *tenant) {
	t.Helper()
	o := ten.owner.cred
	call := func(what, method, path string, body any, want ...int) response {
		t.Helper()
		return must(t, ten.Name+": "+what, want...)(w.c.do(o, method, path, body))
	}
	d := func(label string) string { return label + "." + ten.Slug + ".example.com" }

	for _, a := range []string{"scoped", "oos", "victim"} {
		r := call("asset "+a, "POST", "/api/v1/assets", map[string]any{"name": d(a + "-asset"), "type": "domain",
			"criticality": "high", "description": ten.Name + " " + a + " asset"})
		ten.set("asset."+a, jsonID(r, "id"))
	}
	repo := call("repository asset", "POST", "/api/v1/assets/repository", map[string]any{"name": "example.com/" + ten.Slug + "/app",
		"criticality": "high", "full_name": ten.Slug + "/app"}, 200, 201)
	ten.set("asset.repository", jsonID(repo, "id"))
	risk := call("risk asset", "POST", "/api/v1/assets", map[string]any{"name": d("risk-asset"), "type": "domain",
		"criticality": "high"})
	ten.set("asset.risk", jsonID(risk, "id"))
	call("scope target", "POST", "/api/v1/scope/targets", map[string]any{"target_type": "domain",
		"pattern": "*." + ten.Slug + ".example.com", "description": "matrix scope"})

	// The platform catalog has no row for the screenshot tool, and a heartbeat
	// keeps only tools the catalog knows. A sensor's manifest adds the
	// organization's row; the matrix sensor sends none, so it is added here.
	if _, err := w.db.Exec(`INSERT INTO tools (tenant_id, name, display_name, is_builtin)
		VALUES ($1, 'webshot', 'Webshot', false)`, ten.ID); err != nil {
		t.Fatalf("%s: screenshot tool: %v", ten.Name, err)
	}

	// Sensors: the matrix sensor principal pushes findings for the scoped
	// and the out-of-scope asset; the victim sensor may be deleted.
	call("result policy", "PUT", "/api/v1/sensors/result-policy", map[string]any{"mode": "warn"})
	call("identity policy", "PUT", "/api/v1/sensors/identity-policy", map[string]any{"bearer_keys_allowed": true})
	for _, s := range []string{"matrix", "victim"} {
		r := call("sensor "+s, "POST", "/api/v1/sensors", map[string]any{"name": ten.Slug + "-" + s + "-sensor",
			"type": "worker", "execution_mode": "daemon", "tools": []string{"nuclei", "webshot"}, "capabilities": []string{"vulnerability"}})
		ten.set("sensor."+s, jsonID(r, "sensor", "id"))
		ten.set("sensorkey."+s, jsonID(r, "api_key"))
	}
	sid := ten.get("sensor.matrix")
	r := call("sensor grant", "GET", "/api/v1/sensors/"+sid+"/grant", nil)
	var grant map[string]any
	_ = json.Unmarshal(r.Body, &grant)
	for _, k := range []string{"sensor_id", "legacy_broad", "updated_at", "effective", "profile"} {
		delete(grant, k)
	}
	grant["trust_level"], grant["allow_push_ingest"], grant["tier_ceiling"] = "trusted", true, 2
	call("sensor grant", "PUT", "/api/v1/sensors/"+sid+"/grant", grant)
	key := bearer(ten.get("sensorkey.matrix"))
	must(t, ten.Name+": heartbeat")(w.c.do(key, "POST", "/api/v2/sensor/heartbeat", map[string]any{"status": "online",
		"scanners": []string{"nuclei"}, "tools": []map[string]any{{"name": "nuclei", "kind": "scanner", "installed": true},
			{"name": "webshot", "kind": "scanner", "installed": true}}}))
	w.ingest(t, ten, key)

	// Findings arrive asynchronously; wait for both.
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		r := call("findings", "GET", "/api/v1/findings?per_page=100", nil)
		var list struct {
			Data []struct {
				ID      string `json:"id"`
				Title   string `json:"title"`
				AssetID string `json:"asset_id"`
			} `json:"data"`
		}
		_ = r.json(&list)
		for _, f := range list.Data {
			switch {
			case strings.HasPrefix(f.Title, ten.Name+" scoped finding"):
				ten.set("finding.scoped", f.ID)
				ten.set("asset.scoped.ingest", f.AssetID)
			case strings.HasPrefix(f.Title, ten.Name+" oos finding"):
				ten.set("finding.oos", f.ID)
				ten.set("asset.oos.ingest", f.AssetID)
			case strings.HasPrefix(f.Title, ten.Name+" victim finding"):
				ten.set("finding.victim", f.ID)
			}
		}
		if ten.get("finding.scoped") != "" && ten.get("finding.oos") != "" && ten.get("finding.victim") != "" {
			break
		}
		time.Sleep(time.Second)
	}
	if ten.get("finding.scoped") == "" || ten.get("finding.oos") == "" {
		t.Fatalf("%s: ingested findings not visible", ten.Name)
	}
	call("comment", "POST", "/api/v1/findings/"+ten.get("finding.scoped")+"/comments", map[string]any{"content": ten.Name + " matrix comment"}, 200, 201)

	// Groups: the scope group gives the scoped member its one asset; the
	// role group grants a role through membership; the victim may go.
	for _, g := range []string{"scope", "role", "victim"} {
		r := call("group "+g, "POST", "/api/v1/groups", map[string]any{"name": ten.Name + " " + g + " group",
			"slug": ten.Slug + "-" + g + "-group", "group_type": "team"})
		ten.set("group."+g, jsonID(r, "id"))
	}
	for _, a := range []string{"asset.scoped", "asset.scoped.ingest", "asset.risk"} {
		if id := ten.get(a); id != "" {
			call("group asset", "POST", "/api/v1/groups/"+ten.get("group.scope")+"/assets",
				map[string]any{"asset_id": id, "ownership_type": "primary"}, 200, 201, 204, 409)
		}
	}

	// A stored AI answer: no model is configured in the matrix stack.
	var triage string
	if err := w.db.QueryRow(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, completed_at)
		VALUES ($1, $2, 'manual', 'completed', NOW()) RETURNING id`, ten.ID, ten.get("finding.scoped")).Scan(&triage); err != nil {
		t.Fatalf("%s: triage result: %v", ten.Name, err)
	}
	ten.set("triage.scoped", triage)
	w.seedRiskRequest(t, ten)
	w.seedWebCapture(t, ten, key)

	// Other tenant data, so most {id} routes find a real row to point at.
	r = call("asset group", "POST", "/api/v1/asset-groups", map[string]any{"name": ten.Name + " asset group",
		"environment": "production", "criticality": "high", "description": "matrix"}, 200, 201)
	ten.set("assetgroup", jsonID(r, "id"))
	r = call("scan", "POST", "/api/v1/scans/", map[string]any{"name": ten.Name + " scan", "scan_type": "single",
		"scanner_name": "nuclei", "targets": []string{d("scoped-asset")}, "schedule_type": "manual"}, 200, 201)
	ten.set("scan", jsonID(r, "id"))
	r = call("remediation campaign", "POST", "/api/v1/remediation/campaigns", map[string]any{"name": ten.Name + " campaign",
		"description": "matrix", "priority": "high"}, 200, 201)
	ten.set("campaign", jsonID(r, "id"))
	r = call("pentest campaign", "POST", "/api/v1/pentest/campaigns", map[string]any{"name": ten.Name + " pentest",
		"description": "matrix", "asset_ids": []string{ten.get("asset.scoped")}}, 200, 201)
	ten.set("pentest", jsonID(r, "id"))
	r = call("checklist templates", "GET", "/api/v1/pentest/checklist-templates", nil)
	// A built-in template's id is "builtin:<key>", not a UUID.
	builtin := builtinTemplateRe.FindSubmatch(r.Body)
	if builtin == nil {
		t.Fatalf("%s: no checklist template to add to the campaign", ten.Name)
	}
	call("campaign checklist", "POST", "/api/v1/pentest/campaigns/"+ten.get("pentest")+"/checklists",
		map[string]any{"template_ids": []string{string(builtin[1])}}, 200, 201)
	r = call("victim role", "POST", "/api/v1/roles", map[string]any{"slug": "victim-role", "name": "victim-role",
		"hierarchy_level": 10, "permissions": []string{"assets:read"}})
	ten.set("role.victim", jsonID(r, "id"))
}

// ingest pushes one CTIS report from the matrix sensor: a finding on the
// scoped asset, one on the out-of-scope asset and one to delete.
func (w *world) ingest(t testing.TB, ten *tenant, key credential) {
	t.Helper()
	w.push(t, ten, key, "nuclei", map[string]any{
		"assets": []map[string]any{
			{"id": "a1", "type": "domain_name", "value": "scoped-asset." + ten.Slug + ".example.com"},
			{"id": "a2", "type": "domain_name", "value": "oos-asset." + ten.Slug + ".example.com"},
			{"id": "a3", "type": "domain_name", "value": "victim-asset." + ten.Slug + ".example.com"},
		},
		"findings": []map[string]any{
			{"type": "vulnerability", "title": ten.Name + " scoped finding", "severity": "high", "rule_id": "matrix-1", "asset_ref": "a1", "description": "matrix"},
			{"type": "vulnerability", "title": ten.Name + " oos finding", "severity": "high", "rule_id": "matrix-2", "asset_ref": "a2", "description": "matrix"},
			{"type": "vulnerability", "title": ten.Name + " victim finding", "severity": "medium", "rule_id": "matrix-3", "asset_ref": "a3", "description": "matrix"},
		},
	})
}

// push sends one CTIS report from the matrix sensor.
func (w *world) push(t testing.TB, ten *tenant, key credential, tool string, report map[string]any) {
	t.Helper()
	uid, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	id := uid.String()
	report["version"] = "2.0"
	report["metadata"] = map[string]any{"id": id, "generated_at": time.Now().UTC().Format(time.RFC3339), "channel": "scanner"}
	report["tool"] = map[string]any{"name": tool, "version": "3.3.0"}
	raw, _ := json.Marshal(report)
	sum := sha256.Sum256(raw)
	cred := func(r *http.Request) {
		key(r)
		r.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	}
	req := func(r *http.Request) {
		cred(r)
		r.Header.Set("Content-Type", "application/vnd.ctis+json; version=2.0")
	}
	resp, err := w.c.doRaw(req, "PUT", "/api/v2/sensor/results/"+id, raw)
	must(t, ten.Name+": ingest", 200, 201, 202)(resp, err)
}

// seedRiskRequest stores one waiting request to lower an asset's exposure, so
// the pending-request route has a row to answer with.
func (w *world) seedRiskRequest(t testing.TB, ten *tenant) {
	t.Helper()
	if _, err := w.db.Exec(`INSERT INTO asset_risk_requests (tenant_id, asset_id,
			requested_exposure, requested_criticality, requested_crown_jewel,
			previous_exposure, previous_criticality, previous_crown_jewel,
			lowered_fields, reason, status, tier, required_approvals, decide_by)
		VALUES ($1, $2, 'private', 'high', false, 'public', 'high', false,
			ARRAY['exposure'], 'authz matrix', 'pending', 'single', 1, NOW() + INTERVAL '7 days')`,
		ten.ID, ten.get("asset.risk")); err != nil {
		t.Fatalf("%s: risk request: %v", ten.Name, err)
	}
}

// seedWebCapture turns web screenshots on for the organization and sends one
// capture of a web service, picture included. The report creates the service:
// a sensor's report without a command may not change an asset a person added.
func (w *world) seedWebCapture(t testing.TB, ten *tenant, key credential) {
	t.Helper()
	o := ten.owner.cred
	var settings map[string]any
	if err := must(t, ten.Name+": easm settings")(w.c.do(o, "GET", "/api/v1/easm/settings", nil)).json(&settings); err != nil {
		t.Fatalf("%s: easm settings: %v", ten.Name, err)
	}
	settings["web_screenshots_enabled"] = true
	must(t, ten.Name+": turn screenshots on")(w.c.do(o, "PUT", "/api/v1/easm/settings", settings))

	var shot bytes.Buffer
	if err := png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 8, 6))); err != nil {
		t.Fatal(err)
	}
	url := "https://web-app." + ten.Slug + ".example.com"
	w.push(t, ten, key, "webshot", map[string]any{"assets": []map[string]any{{"id": "o1", "type": "web_origin", "value": url,
		"properties": map[string]any{"web_evidence": []map[string]any{{"url": url + "/", "status_code": 200, "title": "App",
			"screenshot": map[string]any{"data": base64.StdEncoding.EncodeToString(shot.Bytes())}}}}}}})

	deadline := time.Now().Add(60 * time.Second)
	for ten.get("asset.web") == "" && time.Now().Before(deadline) {
		var assets struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		r := must(t, ten.Name+": web asset")(w.c.do(o, "GET", "/api/v1/assets?search=web-app."+ten.Slug, nil))
		_ = r.json(&assets)
		if len(assets.Data) > 0 {
			ten.set("asset.web", assets.Data[0].ID)
			break
		}
		time.Sleep(time.Second)
	}
	if ten.get("asset.web") == "" {
		t.Fatalf("%s: the report created no web service", ten.Name)
	}
	must(t, ten.Name+": group web asset", 200, 201, 204, 409)(w.c.do(o, "POST", "/api/v1/groups/"+ten.get("group.scope")+"/assets",
		map[string]any{"asset_id": ten.get("asset.web"), "ownership_type": "primary"}))
	for time.Now().Before(deadline) {
		var list struct {
			Items []struct {
				ID            string `json:"id"`
				HasScreenshot bool   `json:"has_screenshot"`
			} `json:"items"`
		}
		r := must(t, ten.Name+": web evidence")(w.c.do(o, "GET", "/api/v1/assets/"+ten.get("asset.web")+"/web-evidence", nil))
		_ = r.json(&list)
		if len(list.Items) > 0 && list.Items[0].HasScreenshot {
			ten.set("evidence.web", list.Items[0].ID)
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("%s: the web capture was not stored with its picture", ten.Name)
}

// seedPrincipals creates every user principal of a tenant. full=false
// creates only the system roles (enough for cross-tenant checks).
func (w *world) seedPrincipals(t testing.TB, ten *tenant, full bool) {
	t.Helper()
	sys := func(local, slug, roleID string) *principal {
		p := w.invite(t, ten, local, []string{roleID})
		p.perms, p.fullData = systemRolePerms(slug)
		p.teamRole = slug
		p.adminBypass = slug == "admin" || slug == "owner"
		p.scoped = !p.fullData
		return p
	}
	sys("admin", "admin", roleAdmin)
	member := sys("member", "member", roleMember)
	sys("viewer", "viewer", roleViewer)
	sys("fixer", "fixer", roleFixer)
	sys("fix-lead", "fix_lead", roleFixLead)
	// The plain member is in no group: it sees no asset data at all.
	member.scoped = true
	// Victim account the matrix may suspend, offboard, demote or erase.
	v := w.invite(t, ten, "victim", []string{roleMember})
	ten.set("user.victim", v.userID)
	ten.set("member.victim", w.membershipID(t, ten, v.userID))
	w.drop(v)

	// A suspended member keeps the access token it held before: every
	// route must refuse it.
	s := w.invite(t, ten, "suspended", []string{roleMember})
	must(t, "suspend member")(w.as(t, ten.owner, "POST", "/api/v1/tenants/"+ten.Slug+"/members/"+w.membershipID(t, ten, s.userID)+"/suspend", map[string]any{"reason": "authz matrix"}))
	s.Kind, s.perms = kindRevoked, map[string]bool{}
	if !full {
		return
	}

	scoped := sys("scoped-member", "member", roleMember)
	scoped.scoped, scoped.inScopeGroup = true, true
	must(t, "scope group member")(w.as(t, ten.owner, "POST", "/api/v1/groups/"+ten.get("group.scope")+"/members",
		map[string]any{"user_id": scoped.userID, "role": "member"}))

	for _, cr := range customRoles {
		id := w.createRole(t, ten, cr.slug, cr.fullData, cr.perms, "")
		p := w.invite(t, ten, "custom-"+cr.slug, []string{id})
		p.perms, p.fullData, p.teamRole = toSet(cr.perms), cr.fullData, teamMember
		p.scoped = !cr.fullData
	}
	near := nearAdminPerms()
	id := w.createRole(t, ten, "near-admin", true, near, "")
	p := w.invite(t, ten, "custom-near-admin", []string{id})
	p.perms, p.fullData, p.teamRole = toSet(near), true, teamMember

	for _, tpl := range permission.RoleTemplates() {
		perms := permission.ToStrings(tpl.Permissions)
		// A retired template starts no new role, but roles made from it earlier
		// keep their permissions: such a role is made without the link.
		origin := tpl.ID
		if !tpl.Offered() {
			origin = ""
		}
		id := w.createRole(t, ten, "tpl-"+tpl.ID, tpl.HasFullDataAccess, perms, origin)
		p := w.invite(t, ten, "tpl-"+tpl.ID, []string{id})
		p.perms, p.fullData, p.teamRole = toSet(perms), tpl.HasFullDataAccess, teamMember
		p.scoped = !tpl.HasFullDataAccess
	}

	// Group-derived permissions: a viewer whose group carries the
	// writer-no-approve role.
	gp := sys("group-derived", "viewer", roleViewer)
	must(t, "role group member")(w.as(t, ten.owner, "POST", "/api/v1/groups/"+ten.get("group.role")+"/members",
		map[string]any{"user_id": gp.userID, "role": "member"}))
	must(t, "group role", 200, 201, 204)(w.as(t, ten.owner, "POST", "/api/v1/groups/"+ten.get("group.role")+"/roles",
		map[string]any{"role_id": ten.get("role.writer-no-approve")}))
	gp.perms = union(gp.perms, toSet(customRoles[1].perms))
	gp.scoped = true
	w.resignIn(t, gp)
}

// drop removes a principal from the matrix roster (it stays signed in).
func (w *world) drop(p *principal) {
	delete(w.byName, p.Name)
	for i, q := range w.order {
		if q == p {
			w.order = append(w.order[:i], w.order[i+1:]...)
			return
		}
	}
}

// seedMachines adds the API keys, the sensor and the anonymous caller.
func (w *world) seedMachines(t testing.TB, ten *tenant) {
	t.Helper()
	writer := w.byName[ten.Name+"/custom-writer-no-approve"]
	admin := w.byName[ten.Name+"/admin"]
	mint := func(owner *principal, name string, scopes []string) (string, response) {
		r, err := w.c.do(owner.cred, "POST", "/api/v1/api-keys", map[string]any{"name": name, "scopes": scopes, "expires_in_days": 30, "rate_limit": 100000})
		if err != nil {
			t.Fatalf("mint %s: %v", name, err)
		}
		k := jsonID(r, "key")
		if k == "" {
			k = jsonID(r, "api_key")
		}
		return k, r
	}
	addKey := func(name string, owner *principal, scopes []string) *principal {
		k, r := mint(owner, ten.Slug+"-"+name, scopes)
		if k == "" {
			t.Logf("%s: mint %s refused: %s", ten.Name, name, r)
			return nil
		}
		// The key may exercise its scopes narrowed to its owner's grant.
		eff := map[string]bool{}
		for _, s := range scopes {
			if owner.holds(s) {
				eff[s] = true
			}
		}
		return w.add(&principal{Name: ten.Name + "/key-" + name, T: ten, Kind: kindAPIKey, cred: bearer(k),
			perms: eff, teamRole: "", fullData: false, scoped: true, userID: owner.userID})
	}
	if writer != nil {
		addKey("writer-narrow", writer, []string{"assets:read"})
		// Scopes beyond the creator's own grant: minting must refuse (or
		// narrow the key to what the creator holds).
		if k, r := mint(writer, ten.Slug+"-writer-overreach", []string{"assets:read", "team:roles:write", "audit:read", "assets:delete"}); k != "" {
			ten.set("key.overreach", k)
			w.add(&principal{Name: ten.Name + "/key-writer-overreach", T: ten, Kind: kindAPIKey, cred: bearer(k),
				perms: map[string]bool{"assets:read": true}, scoped: true, userID: writer.userID})
		} else {
			ten.ids["key.overreach.refused"] = fmt.Sprint(r.Status)
		}
	}
	if admin != nil {
		addKey("admin-broad", admin, []string{"assets:read", "findings:read", "team:members:read", "audit:read", "settings:read"})
	}
	w.add(&principal{Name: ten.Name + "/sensor", T: ten, Kind: kindSensor, cred: bearer(ten.get("sensorkey.matrix")), perms: map[string]bool{}})
}

var _ = fmt.Sprintf
