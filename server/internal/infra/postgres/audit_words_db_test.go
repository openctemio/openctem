package postgres

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/testdb"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// An organization searches what it reads: the words of audit_log_words are those
// of the entry as ForOrganization gives it, for every kind of entry. Nothing left
// out of the page can be searched, and nothing on the page is lost.
func TestAuditLogWords_AreWhatTheOrganizationReads_DB(t *testing.T) {
	db := openSensorDB(t)
	const ann, bob = "Ann.Lee+ops@example.com", "bob@example.com"
	for _, c := range []struct {
		what, action, resourceType, actor, message, resource, metadata string
		shows, hides                                                   string // lexemes
	}{
		{"member", "asset.updated", "asset", "Member@Example.org", "Asset owner updated", "Host-1.example.net", `{"note":"x"}`, "member@example.org", ""},
		{"member, no metadata", "asset.updated", "asset", "member@example.org", "Asset owner updated", "", `null`, "member@example.org", ""},
		{"platform setting", "platform.setting_changed", "settings", "platform-admin", "A platform administrator changed this setting", "Assets", `{"setting":"limit.max_assets"}`, "platform-admin", ""},
		{"platform, address in other case", "sso.saml_config_updated", "saml_config", "platform-admin:" + ann, "Changed by " + strings.ToUpper(ann), "Corp " + strings.ToLower(ann), `{}`, "corp", "ann.lee"},
		{"former administrator", "user.created", "user", "platform-admin:gone+x@example.com", "Owner created by gone+x@example.com", "new@example.com", `{}`, "new@example.com", "gone"},
		{"console", "admin_console.tenant_access", "tenant", "console:" + ann, "Console used", "", `{"platform_admin":"` + ann + `"}`, "consol", "ops@example.com"},
		{"support, stored name", "support.session_started", "support_grant", "support:" + ann, "Support session started by " + ann, ann, `{"support_admin":"` + ann + `","support_admin_name":"Ann Lee"}`, "lee", "ops@example.com"},
		{"support, name is an address", "support.session_started", "support_grant", "support:" + ann, "Started by " + ann, "", `{"support_admin":"` + ann + `","support_admin_name":"` + ann + `"}`, "start", "ann.lee"},
		{"support, before names were stored", "support.session_started", "support_grant", "support:" + ann, "Started by " + ann, ann, `{"support_admin":"` + ann + `"}`, "start", "ann.lee"},
		{"owner gives access", "support.grant_created", "support_grant", "owner@example.org", "Granted to " + ann, ann, `{"support_admin":"` + ann + `"}`, "owner@example.org", "ann.lee"},
		{"owner approves", "sso.change_approved", "sso_change", "owner@example.org", "Proposed by " + ann, "", `{"requested_by":"` + ann + `"}`, "owner@example.org", "ann.lee"},
		{"member, requested_by of another kind", "asset.updated", "asset", "member@example.org", "For " + bob, "", `{"requested_by":"` + bob + `"}`, bob, ""},
		{"idle policy as v0.38", "tenant.idle_policy_changed", "tenant", ann, "Idle policy by " + ann, "", `{"enabled":true}`, "idl", "ann.lee"},
		{"idle policy, control plane", "tenant.idle_policy_changed", "tenant", "control-plane", "Idle policy", "", `{}`, "control-plan", ""},
		{"one address ends another", "support.grant_created", "support_grant", "console:lee@example.com", "By joanlee@example.com and lee@example.com", "", `{"support_admin":"joanlee@example.com"}`, "", "jo"},
		{"one address begins another", "sso.saml_config_updated", "saml_config", "console:lee@example.co", "By lee@example.com", "", `{"platform_admin":"lee@example.com"}`, "", "lee@example.com"},
		// The row alone does not say that this other address is an administrator's.
		// The page shows it, so the search finds it.
		{"another administrator in the text", "sso.saml_config_updated", "saml_config", "platform-admin:" + ann, "Taken over from " + bob, bob, `{}`, bob, "ann.lee"},
		{"no text", "user.created", "user", "", "", "", `{}`, "", ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			l, err := auditdom.NewAuditLog(auditdom.Action(c.action), auditdom.ResourceType(c.resourceType), "r", auditdom.ResultSuccess)
			if err != nil {
				t.Fatal(err)
			}
			var meta map[string]any
			if err := json.Unmarshal([]byte(c.metadata), &meta); err != nil {
				t.Fatal(err)
			}
			l.WithActor(shared.ID{}, c.actor).WithMessage(c.message).WithResourceName(c.resource)
			for k, v := range meta {
				l.WithMetadata(k, v)
			}
			name, _ := meta[auditdom.SupportNameKey].(string)
			read := l.WithSupportName(name).ForOrganization()

			var stored, page string
			if err := db.QueryRowContext(t.Context(), `SELECT array_to_string(tsvector_to_array(audit_log_words($1, $2, NULLIF($3, ''), $4, $5, $6::jsonb)), ' '),
					array_to_string(tsvector_to_array(to_tsvector('english', $7)), ' ')`,
				c.message, c.resource, c.actor, c.action, c.resourceType, c.metadata,
				strings.Join([]string{read.Message(), read.ResourceName(), read.ActorEmail(), read.ActorName()}, " ")).Scan(&stored, &page); err != nil {
				t.Fatal(err)
			}
			if stored != page {
				t.Errorf("search has %q\npage has   %q", stored, page)
			}
			words := " " + stored + " "
			if c.shows != "" && !strings.Contains(words, " "+c.shows+" ") {
				t.Errorf("%q is on the page and cannot be searched: %s", c.shows, stored)
			}
			if c.hides != "" && strings.Contains(words, " "+c.hides+" ") {
				t.Errorf("%q can be searched and is not on the page: %s", c.hides, stored)
			}
		})
	}
}

// A search says nothing about the address of a platform administrator, in no way
// the reader can see: for the address of one, of one who was removed and of
// nobody, whole or a part, the entries, the SQL, the plan and the rows the
// database reads are the same.
func TestAuditSearch_SameWorkForAnAdministratorAndNobody_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "auditsearch", "../../../migrations")
	ctx := t.Context()
	repo := NewAuditRepository(&DB{DB: db})
	org := seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// "+" ends a word, so the three letters before it are a word of the address.
	const now, former, nobody = "q7x", "q8x", "q9x"
	host := "@" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8] + ".example.com"
	address := func(who string) string { return who + "+" + who + "ops" + host }
	exec(`INSERT INTO admin_users (email, name) VALUES ($1, 'Ann')`, address(now))
	for _, who := range []string{now, former} {
		for _, prefix := range []string{"platform-admin:", "console:", "support:"} {
			for range 40 {
				exec(`INSERT INTO audit_logs (tenant_id, actor_email, action, resource_type, resource_name, message, metadata)
					VALUES ($1, $2, 'support.accessed', 'support_grant', $3::text, 'Changed by ' || upper($3::text), jsonb_build_object('support_admin', $3::text))`,
					org.String(), prefix+address(who), address(who))
			}
		}
	}
	// Enough other entries for the index to be worth reading, and nothing that
	// changes the plan between two searches.
	exec(`INSERT INTO audit_logs (tenant_id, actor_email, action, resource_type, resource_name, message)
		SELECT $1, 'member' || i || '@example.org', 'asset.updated', 'asset', 'host-' || i, 'Asset owner updated' FROM generate_series(1, 3000) i`, org.String())
	exec(`ALTER TABLE audit_logs SET (autovacuum_enabled = false)`)
	exec(`VACUUM ANALYZE audit_logs`)

	explain := func(q string, args []any) (plan string) {
		t.Helper()
		rows, err := db.QueryContext(ctx, "EXPLAIN (ANALYZE, TIMING OFF, SUMMARY OFF, BUFFERS OFF) "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(line, "Memory") { // of a sort, differs from run to run
				plan += line + "\n"
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	type seen struct{ sql, plan string }
	look := func(term string) seen {
		t.Helper()
		f := auditdom.NewFilter().WithTenantID(org)
		f.SearchTerm = &term
		page, err := repo.List(ctx, f, pagination.New(1, 10))
		if err != nil {
			t.Fatal(err)
		}
		export, err := repo.ExportBatch(ctx, f, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		more, err := repo.HasMoreThan(ctx, f, 0)
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != 0 || len(page.Data) != 0 || len(export) != 0 || more {
			t.Errorf("%s finds %d entries, export %d, more %v", term, page.Total, len(export), more)
		}
		where, args := repo.buildWhereClause(f)
		if len(args) != 2 || args[1] != term {
			t.Fatalf("%s: arguments %v", term, args)
		}
		out := seen{sql: where}
		for _, q := range []string{"SELECT count(*) FROM audit_logs WHERE " + where,
			repo.selectQuery() + " WHERE " + where + " ORDER BY logged_at DESC, id DESC LIMIT 10"} {
			out.plan += explain(q, args)
		}
		// The term itself is in the plan.
		for _, who := range []string{now, former, nobody} {
			out.plan = strings.ReplaceAll(out.plan, who, "TERM")
		}
		return out
	}
	for shape, term := range map[string]func(string) string{
		"whole address": address,
		"three letters": func(who string) string { return who },
		"capitals":      func(who string) string { return strings.ToUpper(address(who)) },
		"with the kind": func(who string) string { return "console:" + address(who) },
		"after a word":  func(who string) string { return "changed " + who },
	} {
		want := look(term(nobody))
		if !strings.Contains(want.plan, "idx_audit_logs_words") {
			t.Errorf("%s: the plan does not read the index:\n%s", shape, want.plan)
		}
		for _, who := range []string{now, former} {
			if got := look(term(who)); got != want {
				t.Errorf("%s, %s: SQL the same: %v\n%s\nfor nobody:\n%s", shape, who, got.sql == want.sql, got.plan, want.plan)
			}
		}
	}
}
