package routes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// No way of reading an organization's log says which platform administrator
// acted, for entries stored in every form so far, and the stored entries and
// their chain stay as they are
// (docs/specs/organization-log-names-no-administrator.md).
func TestOrganizationLog_NamesNoAdministrator_DB(t *testing.T) {
	h := newChainHarness(t)
	org, other := h.organization(0), h.organization(0)
	person := h.newAdmin(admin.AdminRoleOpsAdmin)
	email, adminID := person.a.Email(), person.a.ID().String()
	const address, browser, member = "198.51.100.7", "Firefox-of-the-administrator", "owner@example.com"
	marker := "mk" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")

	ids := map[string]string{}
	// The access an owner gave: its id ties the entries of a session to a name.
	const supportName = "Ann of the support team"
	grantID := uuid.NewString()
	h.exec(`INSERT INTO support_grants (id, tenant_id, admin_id, admin_email, admin_name, scopes, reason, starts_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, '{findings}', 'a valid reason here', now(), now() + interval '1 hour')`, grantID, org, adminID, email, supportName)
	add := func(name string, actorID any, actor, action, resourceType, resourceName, message, metadata string) {
		t.Helper()
		id := uuid.NewString()
		ids[name] = id
		resourceID := "r1"
		if resourceType == "support_grant" {
			resourceID = grantID
		}
		h.exec(`INSERT INTO audit_logs (id, tenant_id, actor_id, actor_email, actor_ip, actor_agent, session_id, action, resource_type, resource_id, resource_name,
				result, severity, message, metadata, changes, logged_at)
			VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, 'session-of-the-administrator', $7, $8, $13, $9, 'success', 'high', $10, $11::jsonb, $12::jsonb, now())`,
			id, org, actorID, actor, address, browser, action, resourceType, resourceName, message+" "+marker, metadata,
			fmt.Sprintf(`{"after":{"contact":%q,"enabled":true}}`, strings.ToUpper(email)), resourceID)
	}
	platform := []string{"sign-in", "owner", "chain", "console", "support", "by id", "by id only", "idle", "support, new"}
	add("sign-in", nil, "platform-admin:"+email, "sso.saml_config_updated", "saml_config", "Corp", "SAML changed", `{"step_up":{"mode":"code"}}`)
	add("owner", nil, "platform-admin:"+email, "user.created", "user", "new@example.com", "Owner created", `{"bootstrap_owner":true}`)
	add("chain", nil, "platform-admin:"+email, "audit.chain_rebaselined", "audit_chain", "", "Chain signed again", fmt.Sprintf(`{"actor_id":%q}`, person.userID.String()))
	add("console", nil, "console:"+email, "admin_console.tenant_access", "tenant", "", "Platform administrator used the console", fmt.Sprintf(`{"platform_admin":%q}`, email))
	add("support", nil, "support:"+email, "support.session_started", "support_grant", email, "Support session started by "+email, fmt.Sprintf(`{"support_admin":%q}`, email))
	// A new entry holds the name itself, which stays when the account is deleted.
	add("support, new", nil, "support:"+email, "support.accessed", "support_grant", email, "Support read findings", fmt.Sprintf(`{"support_admin":%q,"support_admin_name":"Ann, as she was"}`, email))
	add("by id", adminID, email, "member.owner_invitation_sent", "tenant", "", "Ownership offered", `{}`)
	add("by id only", adminID, "", "member.owner_invitation_sent", "tenant", "", "Ownership offered", `{}`)
	// As v0.38 and earlier stored the idle policy: the plain address, and a
	// reason written for administrators.
	add("idle", nil, email, "tenant.idle_policy_changed", "tenant", "", "Idle policy", `{"enabled":true,"reason":"internal-reason"}`)
	// Entries of the organization's own people that name the administrator.
	add("grant", nil, member, "support.grant_created", "support_grant", email, "Support access granted to "+email, fmt.Sprintf(`{"support_admin":%q}`, email))
	add("approval", nil, member, "sso.change_approved", "sso_change", "", "SSO change approved", fmt.Sprintf(`{"requested_by":%q}`, email))

	stored := func() (out string) {
		t.Helper()
		if err := h.db.QueryRowContext(t.Context(), `SELECT string_agg(a::text, '|' ORDER BY a.id) FROM audit_logs a WHERE tenant_id = $1 AND message LIKE '%' || $2`,
			org, marker).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before, chain := stored(), h.chainHashes(org)

	token := h.tenantToken(org, "owner")
	get := func(tok, path string) string {
		t.Helper()
		code, body := h.send(http.MethodGet, "/api/v1/audit-logs"+path, map[string]string{"Authorization": "Bearer " + tok})
		if code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, code, body)
		}
		return body
	}
	clean := func(what, body string) {
		t.Helper()
		low := strings.ToLower(body)
		for _, s := range []string{email, adminID, person.userID.String(), address, browser, "session-of-the-administrator", "step_up", "internal-reason"} {
			if s == address && what == "grant" || s == address && what == "approval" {
				continue // the member's own address
			}
			if s == "step_up" && strings.Contains(low, "audit_log.exported") {
				continue // an export is an entry of the member, who confirmed it
			}
			if strings.Contains(low, strings.ToLower(s)) {
				t.Errorf("%s holds %q: %s", what, s, body)
			}
		}
	}

	for name, id := range ids {
		body := get(token, "/"+id)
		clean(name, body)
		var row struct {
			ActorEmail string `json:"actor_email"`
			ActorIP    string `json:"actor_ip"`
			ActorName  string `json:"actor_name"`
		}
		_ = json.Unmarshal([]byte(body), &row)
		// Only support access names the person: an owner chose them.
		wantName := map[string]string{"support": supportName, "support, new": "Ann, as she was"}[name]
		if row.ActorName != wantName {
			t.Errorf("%s: actor name %q, want %q", name, row.ActorName, wantName)
		}
		if named := strings.Contains(body, supportName); named != (name == "support" || name == "grant") {
			t.Errorf("%s: names the administrator: %v: %s", name, named, body)
		}
		if name == "grant" || name == "approval" {
			if row.ActorEmail != member || row.ActorIP != address {
				t.Errorf("%s: the member's own entry changed: %s", name, body)
			}
		} else if row.ActorEmail != "platform-admin" {
			t.Errorf("%s: actor %q", name, row.ActorEmail)
		}
	}

	type page struct {
		Data  []json.RawMessage `json:"data"`
		Total int               `json:"total"`
	}
	list := func(q string) page {
		t.Helper()
		var p page
		if err := json.Unmarshal([]byte(get(token, q)), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cleanRows := func(what string, rows []json.RawMessage) {
		t.Helper()
		for _, r := range rows {
			w := what
			if strings.Contains(string(r), `"actor_email":"`+member) {
				w = "grant"
			}
			clean(w, string(r))
		}
	}
	all := list("/?per_page=100")
	if len(all.Data) < len(ids) {
		t.Fatalf("the list has %d entries, want at least %d", len(all.Data), len(ids))
	}
	cleanRows("list", all.Data)
	history := list("/resource/support_grant/" + grantID)
	if history.Total != 3 {
		t.Errorf("the history of the grant has %d entries, want 3", history.Total)
	}
	cleanRows("history", history.Data)

	// A filter does not confirm a guess: not the address, a part of it, the
	// id, a person's entries by id, and not through the export either.
	local, _, _ := strings.Cut(email, "@")
	for _, q := range []string{"/?search=" + url.QueryEscape(email), "/?search=" + url.QueryEscape(local), "/?search=" + url.QueryEscape("console:"+email),
		"/?search=" + url.QueryEscape("support:"+email), "/?search=" + url.QueryEscape(strings.ToUpper(email)), "/?search=" + url.QueryEscape(marker+" "+email),
		"/?actor_id=" + adminID, "/user/" + adminID} {
		if p := list(q); p.Total != 0 || len(p.Data) != 0 {
			t.Errorf("%s finds %d entries", q, p.Total)
		}
	}
	// The rest of the text is still found, but not the two entries with the id of
	// an administrator, which no version writes.
	if p := list("/?search=" + marker); p.Total != len(ids)-2 || len(p.Data) != p.Total {
		t.Errorf("searching the text finds %d entries, want %d", p.Total, len(ids)-2)
	}
	if p := list("/?search=" + url.QueryEscape(member)); p.Total != 2 {
		t.Errorf("searching a member finds %d entries, want 2", p.Total)
	}

	for _, format := range []string{"csv", "jsonl"} {
		body := get(token, "/export?format="+format)
		if n := strings.Count(body, marker); n != len(ids) {
			t.Errorf("%s has %d of %d entries", format, n, len(ids))
		}
		for _, line := range strings.Split(body, "\n") {
			w := format
			if strings.Contains(line, member) {
				w = "grant"
			}
			clean(w, line)
		}
		for _, name := range []string{supportName, "Ann, as she was"} {
			if !strings.Contains(body, name) {
				t.Errorf("%s does not name %q in the support entries", format, name)
			}
		}
		if n := strings.Count(body, "platform-admin"); n < len(platform) {
			t.Errorf("%s says platform-admin %d times, want at least %d", format, n, len(platform))
		}
		if body := get(token, "/export?format="+format+"&actor_id="+adminID); strings.Contains(body, marker) {
			t.Errorf("%s by the administrator's id: %s", format, body)
		}
		if body := get(token, "/export?format="+format+"&search="+url.QueryEscape(email)); strings.Contains(body, marker) {
			t.Errorf("%s by the administrator's address: %s", format, body)
		}
	}

	// Another organization reads none of it.
	if body := get(h.tenantToken(other, "owner"), "/?per_page=100"); strings.Contains(body, marker) {
		t.Error("another organization reads these entries")
	}

	// Nothing stored changed, and the chain holds.
	if after := stored(); after != before {
		t.Error("reading changed the stored entries")
	}
	h.assertNotRewritten(org, chain)
	if !strings.Contains(before, email) || !strings.Contains(before, address) {
		t.Error("the stored entries no longer say who, so this test proves nothing")
	}
	var ok struct {
		OK bool `json:"ok"`
	}
	if body := get(token, "/verify"); json.Unmarshal([]byte(body), &ok) != nil || !ok.OK {
		t.Errorf("chain: %s", body)
	}
}
