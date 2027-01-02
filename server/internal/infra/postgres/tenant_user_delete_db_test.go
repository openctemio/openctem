package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Deleting an organization (DELETE FROM tenants) or a user (DELETE FROM users)
// used to fail on foreign keys that neither cascaded nor nulled, e.g.
// pentest_campaigns_tenant_id_fkey and suppression_rules_requested_by_fkey.
// Migration 000242 fixed the keys; the tests below keep it fixed:
//
//   - TestDeleteFKPolicy reads every foreign key to tenants and users from
//     pg_constraint, so a new table cannot quietly reintroduce a blocking key.
//   - TestDeleteTenantAndUser_EverySchemaTable seeds one row in every table
//     that has a tenant_id column, then deletes the user and the tenant.
//   - TestAssetStateHistory_AuditTriggers keeps the audit triggers protecting
//     direct edits while letting the two deletes through.
//
// DB-gated: they need DATABASE_URL pointing at a migrated *_test database.

// blockingFKAllowlist names foreign keys to tenants or users that may keep
// ON DELETE NO ACTION / RESTRICT. Each entry needs the reason the delete
// should be refused. It is empty on purpose: today no key has a reason to
// block deleting an organization or a person.
var blockingFKAllowlist = map[string]string{}

// auditTables keep their rows when the person who acted is deleted: their
// user references must be SET NULL, never CASCADE (nor blocking).
var auditTables = map[string]bool{
	"audit_logs":               true,
	"asset_state_history":      true,
	"exposure_state_history":   true,
	"finding_activities":       true,
	"suppression_rule_audit":   true,
	"finding_status_approvals": true,
	"approval_signoffs":        true,
}

// orphanAllowlist lists tables with a tenant_id column whose rows are meant
// to outlive the tenant: audit evidence, or a deletion queue that must
// outlive it to remove stored files.
var orphanAllowlist = map[string]string{
	"audit_log_chain":                "hash chain of audit_logs; audit evidence, no FK to tenants by design",
	"audit_logs":                     "audit evidence: rows keep their tenant_id and actor_id as recorded and age out by retention; no FK to tenants or users by design",
	"audit_chain_rebaselines":        "record of an admin re-signing the audit chain; evidence, no FK to tenants by design",
	"audit_chain_rebaseline_entries": "hashes a chain rebaseline overwrote; evidence, no FK to tenants by design",
	"audit_chain_anchors":            "chain head left by an audit retention prune; evidence, no FK to tenants by design",
	"priority_class_audit_log":       "append-only priority audit trail; no FK to tenants by design",
	"asset_web_evidence_orphans":     "queue of screenshot files to delete; filled when the tenant's evidence rows cascade away, drained by the retention job so no stored image outlives the tenant",
}

// ownerWrittenTables are written only by the schema owner's functions
// (audit_chain_prune_prefix, audit_chain_rebaseline_apply; migration
// audit_chain_owner_only): the API role, which CI connects this test as,
// holds no INSERT on them. They have no foreign key to tenants (they are in
// orphanAllowlist: deleting an organization keeps its audit evidence), so a
// seeded row would add no cascade path to check. The seeder fills them only
// when the connected role may insert (a single-role run as the owner);
// TestDeleteTenantAndUser_EverySchemaTable checks both facts so this list
// cannot hide a table that does cascade.
var ownerWrittenTables = map[string]bool{
	"audit_chain_anchors":            true,
	"audit_chain_rebaselines":        true,
	"audit_chain_rebaseline_entries": true,
}

func openDeleteTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Ping(); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	return db
}

type refFK struct {
	name    string
	table   string
	cols    []string
	notNull bool
	target  string
	delType string
}

func loadRefFKs(t *testing.T, db *sql.DB) []refFK {
	t.Helper()
	rows, err := db.Query(`
		SELECT c.conname, c.conrelid::regclass::text, c.confrelid::regclass::text, c.confdeltype::text,
		       array_to_string(ARRAY(SELECT a.attname FROM unnest(c.conkey) k JOIN pg_attribute a
		                             ON a.attrelid = c.conrelid AND a.attnum = k), ','),
		       bool_and(a.attnotnull)
		FROM pg_constraint c
		JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
		WHERE c.contype = 'f' AND c.confrelid IN ('tenants'::regclass, 'users'::regclass)
		GROUP BY c.oid, c.conname, c.conrelid, c.confrelid, c.confdeltype, c.conkey
		ORDER BY 2, 1`)
	if err != nil {
		t.Fatalf("list FKs: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []refFK
	for rows.Next() {
		var f refFK
		var cols string
		if err := rows.Scan(&f.name, &f.table, &f.target, &f.delType, &cols, &f.notNull); err != nil {
			t.Fatalf("scan FK: %v", err)
		}
		f.cols = strings.Split(cols, ",")
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate FKs: %v", err)
	}
	return out
}

func TestDeleteFKPolicy(t *testing.T) {
	db := openDeleteTestDB(t)
	fks := loadRefFKs(t, db)
	if len(fks) < 50 {
		t.Fatalf("found only %d FKs to tenants/users; is the schema migrated?", len(fks))
	}
	seen := map[string]bool{}
	for _, f := range fks {
		seen[f.name] = true
		blocking := f.delType == "a" || f.delType == "r"
		if blocking {
			if _, ok := blockingFKAllowlist[f.name]; !ok {
				t.Errorf("%s (%s.%s -> %s) is ON DELETE %s: deleting a %s fails while this row exists. "+
					"Use CASCADE for rows the %s owns, SET NULL for a who-did-it reference, "+
					"or add it to blockingFKAllowlist with the reason it must block",
					f.name, f.table, strings.Join(f.cols, ","), f.target, delTypeName(f.delType),
					strings.TrimSuffix(f.target, "s"), strings.TrimSuffix(f.target, "s"))
			}
			continue
		}
		if f.target == "users" && auditTables[f.table] && f.delType != "n" {
			t.Errorf("%s: audit table %s must keep its rows when a user is deleted (ON DELETE SET NULL), got %s",
				f.name, f.table, delTypeName(f.delType))
		}
		if f.delType == "n" && f.notNull {
			t.Errorf("%s is ON DELETE SET NULL but %s.%s is NOT NULL: the delete would fail",
				f.name, f.table, strings.Join(f.cols, ","))
		}
	}
	for name := range blockingFKAllowlist {
		if !seen[name] {
			t.Errorf("blockingFKAllowlist entry %s no longer exists; remove it", name)
		}
	}
}

func delTypeName(c string) string {
	switch c {
	case "a":
		return "NO ACTION"
	case "r":
		return "RESTRICT"
	case "c":
		return "CASCADE"
	case "n":
		return "SET NULL"
	case "d":
		return "SET DEFAULT"
	}
	return c
}

// --- generic schema seeder ---------------------------------------------------

type seedCol struct {
	name     string
	typ      string // format_type output
	notNull  bool
	hasDef   bool
	skip     bool // identity / generated
	enum     []string
	isArray  bool
	maxLen   int
	checkLit []string // literals from CHECK constraints that mention the column
}

type seedFK struct {
	cols    []string
	ref     string
	refCols []string
}

type seedTable struct {
	name  string
	cols  []seedCol
	fks   []seedFK
	pk    []string
	hasTn bool
}

type schemaSeeder struct {
	t        *testing.T
	ctx      context.Context
	tx       *sql.Tx
	tables   map[string]*seedTable
	rows     map[string]map[string]any // table -> seeded row
	tenantID string
	userID   string
	lastErr  map[string]string
	seq      int
	skipped  []string // ownerWrittenTables the connected role may not insert into
}

// mayInsert reports whether the connected role may insert into table.
func (s *schemaSeeder) mayInsert(table string) bool {
	var ok bool
	if err := s.tx.QueryRowContext(s.ctx, `SELECT has_table_privilege(current_user, $1, 'INSERT')`,
		"public."+table).Scan(&ok); err != nil {
		s.t.Fatalf("privilege of %s: %v", table, err)
	}
	return ok
}

// seedOverrides supplies values the generic rules cannot guess: cross-column
// CHECK constraints and formats. Keep it small; everything else is derived
// from the catalog so new tables are covered without touching this test.
var seedOverrides = map[string]func(s *schemaSeeder) map[string]any{
	// A live lead on one subject (chk_exploration_leads_subject, _closed,
	// _action); a link has one typed end of its kind; a verdict by a checker.
	"exploration_leads": func(*schemaSeeder) map[string]any {
		return map[string]any{"subject_finding_id": nil, "lead_type": "dns.takeover_check", "state": "open",
			"capability": "check.takeover", "tier": 1, "action_hash": strings.Repeat("a", 64), "origin": "rule",
			"likelihood": "medium", "closed_at": nil}
	},
	"exploration_links": func(*schemaSeeder) map[string]any {
		return map[string]any{"rel": "derived_from", "end_kind": "asset", "finding_id": nil, "scan_run_id": nil,
			"ref_lead_id": nil, "effect": nil}
	},
	"exploration_verdicts": func(*schemaSeeder) map[string]any {
		return map[string]any{"verdict": "refuted", "tier": "deterministic", "checker": "scan_run"}
	},
	"explorations": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "continuous", "status": "open"}
	},
	// A connector source (chk_source_retirements_shape), live
	// (chk_source_retirements_restored); its journal row has a prior open
	// status (chk_source_retirement_findings_prior).
	"source_retirements": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "connector", "sender": "seed", "tool": "", "mode": "archive",
			"state": "active", "sensor_id": nil, "restored_at": nil}
	},
	"source_retirement_findings": func(*schemaSeeder) map[string]any {
		return map[string]any{"prior_status": "new", "restored_at": nil, "restore_outcome": nil}
	},
	// A health fact has at least one gap (chk_asset_health_facts_not_empty).
	"asset_health_facts": func(*schemaSeeder) map[string]any {
		return map[string]any{"missing_fields": "{owner}", "missing_links": "{}"}
	},
	// A finished apply run (chk_provider_address_moves_finished) and its
	// journal item with array columns (chk_provider_address_move_items_json).
	"provider_address_moves": func(*schemaSeeder) map[string]any {
		return map[string]any{"mode": "apply", "state": "done", "finished_at": "2026-01-01T00:00:00Z",
			"counts": "{}", "notice": nil}
	},
	"provider_address_move_items": func(*schemaSeeder) map[string]any {
		return map[string]any{"action": "archive", "outcome": "applied", "edges": "[]", "added_edges": "[]", "folded_keys": "[]"}
	},
	// An instance scan zone (global) needs at least one private range.
	"instance_scan_zones": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "seed zone", "ranges": "{10.0.0.0/8}"}
	},
	// Inserting the asset already queued it (trigger); clear that row so the
	// seeder's own insert is the one row of the table.
	"asset_risk_queue": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM asset_risk_queue WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear asset_risk_queue: %v", err)
		}
		return nil
	},
	"asset_port_queue": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM asset_port_queue WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear asset_port_queue: %v", err)
		}
		return nil
	},
	"asset_domain_queue": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM asset_domain_queue WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear asset_domain_queue: %v", err)
		}
		return nil
	},
	"finding_priority_queue": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM finding_priority_queue WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear finding_priority_queue: %v", err)
		}
		return nil
	},
	// The new owner is a second person (a transfer to oneself is refused).
	"tenant_ownership_transfers": func(s *schemaSeeder) map[string]any {
		other := shared.NewID().String()
		mustExecTx(s.t, s.tx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'FK Delete Test 2')`, other, "fkdel-"+other+"@example.test")
		return map[string]any{"from_user_id": s.userID, "to_user_id": other, "status": "pending",
			"created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-04T00:00:00Z"}
	},
	// An exception names one lower-case domain (CHECK on the column).
	"scope_name_exceptions": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "portal.example.gov.xx", "expires_at": "2026-02-01T00:00:00Z"}
	},
	// page is a page key: a format CHECK, not a list of literals.
	"saved_views": func(*schemaSeeder) map[string]any { return map[string]any{"page": "findings"} },
	// A feature key is a lowercase identifier (CHECK on the column).
	"tenant_feature_denies": func(*schemaSeeder) map[string]any {
		return map[string]any{"feature": "pentest"}
	},
	// A grant's scopes, reason and window are checked by the table.
	"support_grants": func(*schemaSeeder) map[string]any {
		return map[string]any{"scopes": "{findings}", "reason": "seeded support grant", "access_level": "read",
			"starts_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z"}
	},
	// A tenant row of the alias table is an observed alias.
	"software_product_aliases": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "name", "value": "seeded", "source": "observed"}
	},
	"signup_events": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "account_created", "source": "password"}
	},
	"easm_weekly_digests": func(*schemaSeeder) map[string]any {
		return map[string]any{"window_from": "2026-01-01T00:00:00Z", "slot": "2026-01-08T00:00:00Z"}
	},
	// A current result written with a comment (its CHECKs tie source to what
	// it points at, and a judgement to its time).
	"finding_ai_results": func(*schemaSeeder) map[string]any {
		return map[string]any{"source": "comment", "run_id": nil, "turn": nil, "triage_id": nil, "result": "real", "known_by": "code", "needs": "{}",
			"detail": nil, "ended_at": nil, "ended_why": nil, "judged": nil, "judged_by": nil, "judged_at": nil}
	},
	// An AI agent is the AI profile of a service account of the same organization.
	"ai_agents": func(s *schemaSeeder) map[string]any {
		id := shared.NewID().String()
		mustExecTx(s.t, s.tx, `INSERT INTO users (id, email, name, kind, service_tenant_id) VALUES ($1, $2, 'FK Delete AI agent', 'service', $3)`,
			id, "fkdel-ai-"+id+"@example.test", s.tenantID)
		return map[string]any{"user_id": id, "attest_due_at": "tomorrow"}
	},
	"ai_runs": func(s *schemaSeeder) map[string]any {
		return map[string]any{"ai_agent_id": s.rows["ai_agents"]["user_id"], "kind": "triage.v1"}
	},
	"ai_mask_maps": func(*schemaSeeder) map[string]any {
		return map[string]any{"created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z"}
	},
	// Only a transaction that carries a label may write one (the via_labels
	// migration): the rows seeded after this one are labeled with it.
	"via_labels": func(s *schemaSeeder) map[string]any {
		id := shared.NewID().String()
		mustExecTx(s.t, s.tx, `SELECT set_config('openctem.via_label', $1, true)`, id)
		return map[string]any{"id": id, "kind": "connected", "name": "FK Delete assistant", "person_id": s.userID}
	},
	"ai_agent_owners": func(s *schemaSeeder) map[string]any {
		return map[string]any{"user_id": s.userID, "group_id": nil}
	},
	"ai_triage_budgets": func(*schemaSeeder) map[string]any {
		return map[string]any{"period_start": "2026-01-01", "period_end": "2026-02-01"}
	},
	// An edge joins two package links of one asset (the scope trigger checks
	// both ends): add a second link next to the seeded one.
	"asset_software_edges": func(s *schemaSeeder) map[string]any {
		first := s.rows["asset_software"]
		var second string
		if err := s.tx.QueryRowContext(s.ctx, `INSERT INTO asset_software (tenant_id, asset_id, product_id, software_version_id,
				location, source, confidence)
			SELECT tenant_id, asset_id, product_id, software_version_id, $2, 'package', 100 FROM asset_software WHERE id = $1
			RETURNING id`, first["id"], s.uniq()).Scan(&second); err != nil {
			s.t.Fatalf("insert second package link: %v", err)
		}
		return map[string]any{"parent_id": first["id"], "child_id": second, "asset_id": first["asset_id"]}
	},
	// A correlation joins two different findings of the tenant.
	"finding_correlations": func(s *schemaSeeder) map[string]any {
		first := s.rows["findings"]
		var second string
		if err := s.tx.QueryRowContext(s.ctx, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT tenant_id, asset_id, source, tool_name, message, severity, $2, status FROM findings WHERE id = $1
			RETURNING id`, first["id"], s.uniq()).Scan(&second); err != nil {
			s.t.Fatalf("insert second finding: %v", err)
		}
		return map[string]any{"primary_id": first["id"], "member_id": second}
	},
	// A same-issue link joins two different findings of the tenant.
	"finding_issue_links": func(s *schemaSeeder) map[string]any {
		first := s.rows["findings"]
		var second string
		if err := s.tx.QueryRowContext(s.ctx, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT tenant_id, asset_id, source, tool_name, message, severity, $2, status FROM findings WHERE id = $1
			RETURNING id`, first["id"], s.uniq()).Scan(&second); err != nil {
			s.t.Fatalf("insert second finding: %v", err)
		}
		return map[string]any{"primary_id": first["id"], "member_id": second, "rule": "secret_value", "state": "active",
			"ended_at": nil, "ended_by": nil}
	},
	// A link key is a hex SHA-256.
	"finding_link_keys": func(s *schemaSeeder) map[string]any {
		return map[string]any{"kind": "secret_value", "key": strings.Repeat("ab", 32), "start_line": nil, "end_line": nil}
	},
	"vex_statements": func(*schemaSeeder) map[string]any {
		return map[string]any{"vuln_id": "CVE-2026-0001", "status": "affected", "origin": "manual",
			"justification": nil, "versions": "{}", "version_range": nil}
	},
	"asset_relationships": func(s *schemaSeeder) map[string]any {
		var second string
		if err := s.tx.QueryRowContext(s.ctx, `INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, $2, 'host') RETURNING id`,
			s.tenantID, s.uniq()).Scan(&second); err != nil {
			s.t.Fatalf("insert second asset: %v", err)
		}
		return map[string]any{"target_asset_id": second}
	},
	"audit_chain_anchors": func(*schemaSeeder) map[string]any {
		h := strings.Repeat("ab", 32)
		return map[string]any{"anchor_hash": h, "archive_sha256": h, "pruned_count": 1}
	},
	"audit_chain_rebaseline_entries": func(*schemaSeeder) map[string]any {
		h := strings.Repeat("ab", 32)
		return map[string]any{"old_hash": h, "old_prev_hash": "", "new_hash": h, "new_prev_hash": ""}
	},
	// content_sha256 and version_digest have a sha256 format CHECK.
	"ai_knowledge_documents": func(*schemaSeeder) map[string]any {
		return map[string]any{"content_sha256": "sha256:" + strings.Repeat("ab", 32)}
	},
	"ai_run_knowledge": func(*schemaSeeder) map[string]any {
		return map[string]any{"version_digest": "sha256:" + strings.Repeat("ab", 32)}
	},
	// filename_sha256 has a lower-case hex CHECK.
	"content_pack_blobs": func(*schemaSeeder) map[string]any {
		return map[string]any{"digest": "sha256:" + strings.Repeat("ab", 32), "size_bytes": "1", "file_count": "1"}
	},
	"content_packs": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "seed", "version": "1", "kind": "wordlist", "tier": "T0", "status": "active", "source": "upload"}
	},
	// The counts of a day's snapshot row are tied together by a CHECK (overdue
	// and without a deadline are parts of the open ones), and only a service or
	// a unit has a subject id.
	"dash_open_day": func(*schemaSeeder) map[string]any {
		return map[string]any{"subject_kind": "organization", "subject_id": "00000000-0000-0000-0000-000000000000",
			"priority_class": "P1", "open_count": "1", "overdue": "1", "no_deadline": "0"}
	},
	// Rule sources: an organization's git source and a candidate snapshot.
	"content_sources": func(*schemaSeeder) map[string]any {
		return map[string]any{"scope": "tenant", "slug": "seed", "rule_namespace": "seed", "kind": "semgrep-rules", "origin": "git",
			"url": "https://git.example.com/acme/rules.git", "ref": "main", "path": "", "archive_sha256": nil,
			"availability": nil, "official": false, "promotion_policy": "auto", "storage_mode": "mirror",
			"sync_interval_minutes": 60, "last_sync_status": "pending", "last_sync_report": nil,
			"credential_encrypted": nil, "credential_updated_at": nil, "webhook_secret_hash": nil,
			"ca_pem": nil, "current_snapshot_id": nil, "previous_snapshot_id": nil}
	},
	"content_source_snapshots": func(*schemaSeeder) map[string]any {
		return map[string]any{"scope": "tenant", "digest": "sha256:" + strings.Repeat("ab", 32), "platform_pack_id": nil,
			"tier": "T0", "state": "candidate", "size_bytes": "1", "file_count": "1", "file_index": "[]", "rules": "[]",
			"lint": "{}", "diff": "{}", "checks": "{}", "signature": "{}"}
	},
	// Content catalog (RFC-099): an organization package with valid
	// digests; a request that has no target (uninstall) and no decider yet
	// (the decider must differ from the requester).
	"content_packages": func(*schemaSeeder) map[string]any {
		return map[string]any{"type": "rules", "origin": "organization", "tier": "T0",
			"manifest_digest": "sha256:" + strings.Repeat("a", 64), "artifact_digest": "sha256:" + strings.Repeat("b", 64),
			"revoked_at": nil, "revoke_reason": nil, "platform_pack_id": nil}
	},
	"content_install_requests": func(*schemaSeeder) map[string]any {
		return map[string]any{"action": "uninstall", "target_row_id": nil, "status": "pending", "decided_by": nil}
	},
	"ingest_receipts": func(s *schemaSeeder) map[string]any {
		return map[string]any{"filename_sha256": strings.Repeat("ab", 32), "source_kind": "upload", "source_ref": s.uniq(),
			"coverage": "partial", "status": "completed", "errors": "[]", "findings_untouched": nil}
	},
	// digest is a SHA-256 (CHECK: 32 bytes); part and size have range CHECKs.
	"ingest_payloads": func(*schemaSeeder) map[string]any {
		return map[string]any{"part": 0, "size_bytes": 1, "digest": strings.Repeat("d", 32), "sealed": "s", "key_id": "k"}
	},
	// key_hash is a hex SHA-256 (CHECK); a pending key has no answer yet.
	"idempotency_keys": func(*schemaSeeder) map[string]any {
		return map[string]any{"key_hash": strings.Repeat("ab", 32), "state": "pending", "request_sha256": nil,
			"status": nil, "response": nil, "receipt_id": nil}
	},
	// fingerprint has a NOT LIKE CHECK; its literal is the excluded pattern.
	"finding_fingerprints": func(s *schemaSeeder) map[string]any { return map[string]any{"fingerprint": s.uniq()} },
	// host has a length CHECK.
	"scan_run_log_hosts": func(s *schemaSeeder) map[string]any { return map[string]any{"host": s.uniq() + ".example"} },
	// target_version has a range CHECK.
	"finding_rekey_runs": func(*schemaSeeder) map[string]any { return map[string]any{"target_version": "2"} },
	// A move goes to a named status (chk_jira_own_moves_target).
	"jira_own_moves": func(*schemaSeeder) map[string]any {
		return map[string]any{"to_status": "Done"}
	},
	// Ticket links: an issue key (CHECK) and exactly one object (the finding).
	"ticket_links": func(*schemaSeeder) map[string]any {
		return map[string]any{"external_key": "SEC-1", "campaign_id": nil, "task_id": nil, "role": "own", "state": "active", "source": "person", "provider": "jira"}
	},
	// Lifecycle catalog: a key pattern, a closed status set, a closure reason
	// only under a closed status, and an object spec (CHECKs, RFC-110).
	"lifecycle_sub_statuses": func(*schemaSeeder) map[string]any {
		return map[string]any{"key": "seed_sub", "canonical_status": "new", "closure_reason": nil, "labels": "{}", "archived_at": nil}
	},
	"lifecycle_schemes": func(*schemaSeeder) map[string]any {
		return map[string]any{"key": "seed_scheme", "context": nil, "published_version_id": nil, "archived_at": nil}
	},
	"lifecycle_scheme_versions": func(*schemaSeeder) map[string]any {
		return map[string]any{"state": "draft", "version": 1, "spec": "{}"}
	},
	// emoji has a length CHECK.
	"comment_reactions": func(*schemaSeeder) map[string]any { return map[string]any{"emoji": "👍"} },
	// kind is a closed set and redirect_uris must list 1 to 20 URIs (RFC-062).
	"mcp_oauth_clients": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "organization", "redirect_uris": "{https://client.example/cb}"}
	},
	"scan_zones": func(*schemaSeeder) map[string]any { return map[string]any{"is_default": "true"} },
	// capability is "<verb>.<object>" (CHECK, RFC-093).
	"asset_coverage": func(*schemaSeeder) map[string]any { return map[string]any{"capability": "scan.ports"} },
	// A report file is in the row (content) or in the file storage (key and
	// provider); CHECK chk_*_stored wants one of them.
	"pentest_report_templates": func(*schemaSeeder) map[string]any { return map[string]any{"content": "docx"} },
	"pentest_report_files":     func(*schemaSeeder) map[string]any { return map[string]any{"content": "pdf"} },
	"sensors":                  func(*schemaSeeder) map[string]any { return map[string]any{"status": "active"} },
	"scan_window_policies": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "allow", "timezone": "UTC", "slots": `[{"days":[1],"start":"09:00","end":"17:00"}]`}
	},
	// A subscription is on exactly one item: the seeded finding, no task; the
	// reason is a closed set (CHECKs; RFC-120).
	"work_item_subscriptions": func(*schemaSeeder) map[string]any {
		return map[string]any{"task_id": nil, "reason": "manual", "state": "subscribed"}
	},
	// A severity request carries a reason, a tier and severities (CHECKs).
	"finding_severity_requests": func(*schemaSeeder) map[string]any {
		return map[string]any{"reason": "probe", "tier": "peer", "requested_severity": "low", "previous_severity": "high", "status": "pending"}
	},
	// An asset risk request carries values, a reason, a tier and lowered fields (CHECKs).
	"asset_risk_requests": func(*schemaSeeder) map[string]any {
		return map[string]any{"reason": "probe", "tier": "peer", "status": "pending",
			"requested_exposure": "isolated", "requested_criticality": "low", "requested_crown_jewel": false,
			"previous_exposure": "public", "previous_criticality": "high", "previous_crown_jewel": true,
			"lowered_fields": "{exposure}"}
	},
	// An import mapping's name is a slug and its source a closed set (CHECKs; RFC-126).
	"import_mappings": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "probe-mapping", "source": "csv", "latest_version": 1}
	},
	// An enrollment token lives at most 30 days and allows 1 to 1000 uses
	// (CHECKs).
	"sensor_enrollment_tokens": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "probe-token", "max_uses": 1, "use_count": 0, "labels": "{}",
			"created_at": "2026-10-05T10:00:00Z", "expires_at": "2026-10-06T10:00:00Z"}
	},
	// A person can only hold a role that no team manages, so the seeded role is
	// not tied to a team (the managed-team column is filled from its foreign
	// key otherwise).
	"roles": func(*schemaSeeder) map[string]any {
		return map[string]any{"managed_group_id": nil}
	},
	// A tool source key names a source id (format CHECK).
	"tool_source_keys": func(*schemaSeeder) map[string]any {
		return map[string]any{"source": "shodan", "key_enc": "probe-ciphertext"}
	},
	"scan_window_overrides": func(*schemaSeeder) map[string]any {
		return map[string]any{"reason": "incident rescan now", "starts_at": "2026-10-05T10:00:00Z", "ends_at": "2026-10-05T11:00:00Z"}
	},
	// link_id is the 16-byte random id of sync-feed/v1 and mailbox a lowercase
	// mailbox name (CHECKs); edge_sync_objects holds up to a bounded blob.
	"edge_links": func(*schemaSeeder) map[string]any {
		return map[string]any{"link_id": strings.Repeat("l", 16), "mailbox": "edge-mailbox"}
	},
	"edge_sync_objects": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "page", "seq": 1, "data": "x"}
	},
	// public_key is 32 bytes (lib/pq sends a string to a bytea parameter as raw
	// bytes), thumbprint 43 base64url characters, status a
	// closed set (CHECKs; RFC-052).
	"sensor_keys": func(*schemaSeeder) map[string]any {
		return map[string]any{"public_key": strings.Repeat("k", 32), "thumbprint": strings.Repeat("A", 43), "status": "active"}
	},
	// The insert trigger on proxy_pools already gave the organization its row;
	// clear it so the seeder writes its own.
	"tenants_with_proxy_pools": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM tenants_with_proxy_pools WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear trigger row: %v", err)
		}
		return nil
	},
	// The insert trigger on tenants already gave the organization its row;
	// replace it with one that names the seeded user, so deleting that user is
	// checked on updated_by too.
	"work_email_settings": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM work_email_settings WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear trigger row: %v", err)
		}
		return map[string]any{"updated_by": s.userID}
	},
	// profile has a format CHECK (RFC-052 grants). The insert trigger on
	// sensors already gave the seeded sensor its grant; replace it with one
	// that names the seeded user (updated_by).
	"sensor_grants": func(s *schemaSeeder) map[string]any {
		if _, err := s.tx.ExecContext(s.ctx, `DELETE FROM sensor_grants WHERE tenant_id = $1`, s.tenantID); err != nil {
			s.t.Fatalf("clear trigger grants: %v", err)
		}
		return map[string]any{"profile": "internal-network-scanner"}
	},
	// tool and schema_digest have format CHECKs; values must be an object.
	"sensor_tool_settings": func(*schemaSeeder) map[string]any {
		return map[string]any{"tool": "nuclei", "values": `{}`,
			"schema_digest": "sha256:" + strings.Repeat("0", 64)}
	},
	// Organization tool defaults: the same CHECKs as sensor_tool_settings.
	"tenant_tool_settings": func(*schemaSeeder) map[string]any {
		return map[string]any{"tool": "nuclei", "values": `{}`,
			"schema_digest": "sha256:" + strings.Repeat("0", 64)}
	},
	// An organization's own sensor product: a token, never openctemio-*.
	"tenant_sensor_products": func(s *schemaSeeder) map[string]any {
		return map[string]any{"product": "acme-" + strings.ToLower(s.uniq())}
	},
	// type has a format CHECK, not a list of literals.
	"sensor_events": func(*schemaSeeder) map[string]any { return map[string]any{"type": "online"} },
	// Definitions (RFC-044): namespace has a format CHECK; a tenant
	// definition is not a CVE and comes from a report or a user.
	"vulnerabilities": func(s *schemaSeeder) map[string]any {
		return map[string]any{"kind": "exposure", "namespace": "NUCLEI", "external_id": s.uniq(), "origin": "report"}
	},
	"definition_identifiers": func(s *schemaSeeder) map[string]any {
		return map[string]any{"namespace": "NUCLEI", "external_id": s.uniq(), "is_primary": "false", "asserted_by": "report"}
	},
	"definition_taxonomy": func(*schemaSeeder) map[string]any {
		return map[string]any{"namespace": "CWE", "external_id": "CWE-79", "asserted_by": "report"}
	},
	// An edge needs two different definitions in the tenant's scope.
	"definition_relations": func(s *schemaSeeder) map[string]any {
		var second string
		if err := s.tx.QueryRowContext(s.ctx, `INSERT INTO vulnerabilities (tenant_id, kind, namespace, external_id, title, origin)
			VALUES ($1, 'exposure', 'NUCLEI', $2, 't', 'report') RETURNING id`, s.tenantID, s.uniq()).Scan(&second); err != nil {
			s.t.Fatalf("insert second definition: %v", err)
		}
		return map[string]any{"to_id": second, "to_scope": s.tenantID, "scope_tenant_id": s.tenantID, "asserted_by": "report"}
	},
	// The primary link is ord 0.
	"finding_definitions": func(*schemaSeeder) map[string]any {
		return map[string]any{"role": "primary", "ord": "0", "asserted_by": "report"}
	},
	// findings.definition_id must name one of the finding's own links, which
	// do not exist yet when the finding is seeded.
	"findings": func(*schemaSeeder) map[string]any { return map[string]any{"definition_id": nil} },
	// A per-sensor DNS answer: a lower-case name and 1-16 addresses (CHECKs).
	"name_resolutions": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "host.example.com", "addrs": "{192.0.2.7}"}
	},
	// A campaign job belongs to one campaign and has a person or a team, never
	// both; a result only when done (chk_campaign_work_items_*).
	"campaign_work_items": func(*schemaSeeder) map[string]any {
		return map[string]any{"remediation_campaign_id": nil, "assignee_group_id": nil, "state": "open", "result": nil}
	},
	// A record never follows itself (chk_asset_attributions_follows_other).
	"asset_attributions": func(*schemaSeeder) map[string]any { return map[string]any{"follows_host_id": nil} },
	// An organization wordlist: a short name (CHECK), a closed purpose, a
	// content hash and a line count in range (CHECKs).
	"tenant_wordlists": func(*schemaSeeder) map[string]any {
		return map[string]any{"name": "words", "purpose": "dns-labels", "lines": "1", "sha256": strings.Repeat("ab", 32)}
	},
	// An organization detection rule: a closed kind, a rule id, a content
	// hash and an object body (CHECKs).
	"tenant_content_rules": func(*schemaSeeder) map[string]any {
		return map[string]any{"kind": "secret-rules", "rule_id": "r1", "sha256": strings.Repeat("ab", 32), "body": "{}"}
	},
	// A CI gate policy names its repository or business unit only for that
	// scope (chk_ci_gate_policies_scope).
	"ci_gate_policies": func(*schemaSeeder) map[string]any {
		return map[string]any{"scope_type": "tenant", "repository_asset_id": nil, "business_unit_id": nil}
	},
	// digest has a format CHECK; manifest and ignored have type CHECKs.
	// digest and health have CHECKs; report must be an object.
	"sensor_config_reports": func(*schemaSeeder) map[string]any {
		return map[string]any{"digest": "sha256:" + strings.Repeat("cd", 32), "health": "ok", "report": "{}"}
	},
	// Bug-bounty programs (RFC-065): hex hashes, an https URL, typed JSON.
	"bounty_programs": func(*schemaSeeder) map[string]any {
		return map[string]any{"terms_sha256": strings.Repeat("ab", 32), "program_url": "https://p.example/policy",
			"status": "active", "scope_source": "paste", "rules": "{}", "scope_items": "[]", "group_id": nil,
			"public_program_id": nil}
	},
	// A person accepting a program's terms (RFC-065 §15): a hex hash.
	"bounty_program_attestations": func(*schemaSeeder) map[string]any {
		return map[string]any{"terms_sha256": strings.Repeat("cd", 32)}
	},
	"bounty_program_exclusions": func(s *schemaSeeder) map[string]any {
		return map[string]any{"target_type": "domain", "pattern": s.uniq() + ".example"}
	},
	// A program entry needs its program; an ownership entry has none.
	"scope_targets": func(*schemaSeeder) map[string]any {
		return map[string]any{"authorization_source": "program", "letter_id": nil}
	},
	// A letter has a hex file hash and a window of at most 2 years.
	"authorization_letters": func(*schemaSeeder) map[string]any {
		return map[string]any{"file_sha256": strings.Repeat("ab", 32), "valid_from": "2026-01-01T00:00:00Z",
			"valid_until": "2026-06-01T00:00:00Z", "title": "seed"}
	},
	"scope_snapshots": func(*schemaSeeder) map[string]any {
		return map[string]any{"sha256": strings.Repeat("ab", 32), "body": "{}"}
	},
	"scan_run_scope_snapshots": func(*schemaSeeder) map[string]any {
		return map[string]any{"sha256": strings.Repeat("ab", 32)}
	},
	"sensor_manifests": func(*schemaSeeder) map[string]any {
		return map[string]any{"digest": "sha256:" + strings.Repeat("ab", 32), "manifest": "{}", "ignored": "[]"}
	},
}

var (
	litRe   = regexp.MustCompile(`'((?:[^']|'')*)'`)
	varchRe = regexp.MustCompile(`^(?:character varying|character|varchar)\((\d+)\)`)
)

func loadSchema(t *testing.T, ctx context.Context, tx *sql.Tx) map[string]*seedTable {
	t.Helper()
	tables := map[string]*seedTable{}
	loadSchemaColumns(t, ctx, tx, tables)
	loadSchemaConstraints(t, ctx, tx, tables)
	return tables
}

func loadSchemaColumns(t *testing.T, ctx context.Context, tx *sql.Tx, tables map[string]*seedTable) {
	t.Helper()
	rows, err := tx.QueryContext(ctx, `
		SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, a.atthasdef,
		       a.attidentity <> '' OR a.attgenerated <> '',
		       COALESCE((SELECT array_to_string(array_agg(e.enumlabel ORDER BY e.enumsortorder), chr(31))
		                 FROM pg_enum e WHERE e.enumtypid = a.atttypid), ''),
		       ty.typcategory = 'A'
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		JOIN pg_type ty ON ty.oid = a.atttypid
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
		ORDER BY c.relname, a.attnum`)
	if err != nil {
		t.Fatalf("load columns: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var tbl string
		var c seedCol
		var enum string
		if err := rows.Scan(&tbl, &c.name, &c.typ, &c.notNull, &c.hasDef, &c.skip, &enum, &c.isArray); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		if enum != "" {
			c.enum = strings.Split(enum, "\x1f")
		}
		if m := varchRe.FindStringSubmatch(c.typ); m != nil {
			c.maxLen, _ = strconv.Atoi(m[1])
		}
		st := tables[tbl]
		if st == nil {
			st = &seedTable{name: tbl}
			tables[tbl] = st
		}
		if c.name == "tenant_id" {
			st.hasTn = true
		}
		st.cols = append(st.cols, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
}

func loadSchemaConstraints(t *testing.T, ctx context.Context, tx *sql.Tx, tables map[string]*seedTable) {
	t.Helper()
	rows, err := tx.QueryContext(ctx, `
		SELECT c.conrelid::regclass::text, c.contype::text, c.confrelid::regclass::text,
		       array_to_string(ARRAY(SELECT a.attname FROM unnest(c.conkey) WITH ORDINALITY k(n, i)
		            JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n ORDER BY k.i), ','),
		       array_to_string(ARRAY(SELECT a.attname FROM unnest(c.confkey) WITH ORDINALITY k(n, i)
		            JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n ORDER BY k.i), ','),
		       pg_get_constraintdef(c.oid)
		FROM pg_constraint c
		JOIN pg_class r ON r.oid = c.conrelid
		JOIN pg_namespace n ON n.oid = r.relnamespace AND n.nspname = 'public'
		WHERE c.contype IN ('f', 'c', 'p') AND NOT r.relispartition`)
	if err != nil {
		t.Fatalf("load constraints: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var tbl, typ, ref, cols, refCols, def string
		if err := rows.Scan(&tbl, &typ, &ref, &cols, &refCols, &def); err != nil {
			t.Fatalf("scan constraint: %v", err)
		}
		st := tables[tbl]
		if st == nil {
			continue
		}
		switch typ {
		case "p":
			st.pk = strings.Split(cols, ",")
		case "f":
			st.fks = append(st.fks, seedFK{cols: strings.Split(cols, ","), ref: ref, refCols: strings.Split(refCols, ",")})
		case "c":
			for i := range st.cols {
				col := &st.cols[i]
				if !regexp.MustCompile(`\b` + regexp.QuoteMeta(col.name) + `\b`).MatchString(def) {
					continue
				}
				for _, m := range litRe.FindAllStringSubmatch(def, -1) {
					col.checkLit = append(col.checkLit, strings.ReplaceAll(m[1], "''", "'"))
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate constraints: %v", err)
	}
}

func (s *schemaSeeder) uniq() string {
	s.seq++
	return fmt.Sprintf("s%s%d", strings.ReplaceAll(s.tenantID, "-", ""), s.seq)
}

// value returns a literal for a column that has no FK, for the given attempt.
func (s *schemaSeeder) value(c seedCol, attempt int) any {
	if len(c.enum) > 0 {
		return c.enum[attempt%len(c.enum)]
	}
	if c.isArray {
		return "{}"
	}
	if len(c.checkLit) > 0 && (strings.Contains(c.typ, "char") || c.typ == "text") {
		return c.checkLit[attempt%len(c.checkLit)]
	}
	switch {
	case c.typ == "uuid":
		return shared.NewID().String()
	case c.typ == "text" || strings.HasPrefix(c.typ, "character") || c.typ == "citext":
		v := s.uniq()
		if c.maxLen > 0 && len(v) > c.maxLen {
			v = v[len(v)-c.maxLen:]
		}
		return v
	}
	if v, ok := scalarValue(c.typ, attempt); ok {
		return v
	}
	return s.uniq()
}

// scalarLiterals are the literals for non-text scalar types; a second
// entry is tried on the retry (CHECKs that want true or a JSON array).
var scalarLiterals = map[string][]string{
	"smallint":                    {"1"},
	"integer":                     {"1"},
	"bigint":                      {"1"},
	"real":                        {"1"},
	"double precision":            {"1"},
	"boolean":                     {"false", "true"},
	"date":                        {"today"},
	"interval":                    {"1 hour"},
	"jsonb":                       {"{}", "[]"},
	"json":                        {"{}", "[]"},
	"inet":                        {"10.0.0.1"},
	"cidr":                        {"10.0.0.0/24"},
	"macaddr":                     {"00:00:00:00:00:01"},
	"bytea":                       {`\x00`},
	"tsvector":                    {""},
	"timestamp with time zone":    {"now"},
	"timestamp without time zone": {"now"},
	"time without time zone":      {"00:00"},
	"time with time zone":         {"00:00"},
}

// scalarValue returns a literal for a non-text scalar type.
func scalarValue(typ string, attempt int) (string, bool) {
	if strings.HasPrefix(typ, "numeric") {
		typ = "integer"
	}
	if i := strings.Index(typ, "("); i > 0 && strings.HasPrefix(typ, "time") {
		typ = typ[:i] + typ[strings.Index(typ, ")")+1:]
	}
	v, ok := scalarLiterals[typ]
	if !ok {
		return "", false
	}
	return v[attempt%len(v)], true
}

// refRow returns the row a FK should point at, or nil when none exists yet.
func (s *schemaSeeder) refRow(table string) map[string]any {
	switch table {
	case "tenants":
		return map[string]any{"id": s.tenantID}
	case "users":
		return map[string]any{"id": s.userID}
	}
	return s.rows[table]
}

func (s *schemaSeeder) existingGlobalRow(table string) map[string]any {
	var raw []byte
	err := s.tx.QueryRowContext(s.ctx, fmt.Sprintf(`SELECT to_jsonb(t) FROM %s t LIMIT 1`, quoteIdent(table))).Scan(&raw)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func quoteIdent(s string) string {
	if strings.Contains(s, ".") {
		parts := strings.SplitN(s, ".", 2)
		return quoteIdent(parts[0]) + "." + quoteIdent(parts[1])
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func asText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// trySeed inserts one row into st. strict=true refuses to leave a nullable
// FK to an unseeded table empty, so the first passes wire up as many
// relations (and so as many cascade paths) as possible.
func (s *schemaSeeder) trySeed(st *seedTable, strict bool) bool {
	// The database writes the chain row of every audit row (trigger
	// audit_log_chain_append): take that one instead of inserting another.
	if st.name == "audit_log_chain" {
		lg := s.rows["audit_logs"]
		if lg == nil {
			return false
		}
		var raw []byte
		if err := s.tx.QueryRowContext(s.ctx, `SELECT to_jsonb(c) FROM audit_log_chain c WHERE audit_log_id = $1`,
			asText(lg["id"])).Scan(&raw); err != nil {
			s.lastErr[st.name] = err.Error()
			return false
		}
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		s.rows[st.name] = m
		return true
	}
	if ownerWrittenTables[st.name] && !s.mayInsert(st.name) {
		s.skipped = append(s.skipped, st.name)
		return true
	}
	fkVal, ok := s.fkValues(st, strict)
	if !ok {
		return false
	}
	if o := seedOverrides[st.name]; o != nil {
		for k, v := range o(s) {
			fkVal[k] = v
		}
	}
	for attempt := 0; attempt < 4; attempt++ {
		if s.insertRow(st, fkVal, attempt) {
			delete(s.lastErr, st.name)
			return true
		}
	}
	return false
}

// fkValues picks, for every FK of st, the seeded row it points at. It
// reports false when a required (or, in strict mode, any) target is missing.
func (s *schemaSeeder) fkValues(st *seedTable, strict bool) (map[string]any, bool) {
	fkVal := map[string]any{}
	for _, fk := range st.fks {
		if fk.ref == st.name {
			continue // self reference: leave NULL
		}
		if st.name == "admin_users" && fk.ref == "users" {
			// A platform administrator cannot also be an organization member
			// (000226 trigger), and the seeded user is one: leave user_id NULL,
			// an API-key administrator identity.
			continue
		}
		row := s.refRow(fk.ref)
		if row == nil {
			if ref, ok := s.tables[fk.ref]; ok && !ref.hasTn {
				row = s.existingGlobalRow(fk.ref)
				if row == nil && s.seedGlobal(ref) {
					row = s.rows[fk.ref]
				}
			}
		}
		required := false
		for _, c := range fk.cols {
			for _, col := range st.cols {
				// tenant_id is always the seeded tenant, so it never makes a
				// key required: findings (id, tenant_id, definition_id) ->
				// finding_definitions is optional while definition_id is NULL.
				if col.name == c && c != "tenant_id" && col.notNull && !col.hasDef {
					required = true
				}
			}
		}
		if row == nil {
			if required || strict {
				s.lastErr[st.name] = "waiting for " + fk.ref
				return nil, false
			}
			continue
		}
		for i, c := range fk.cols {
			if c == "tenant_id" {
				continue
			}
			if v, ok := row[fk.refCols[i]]; ok && v != nil {
				if _, set := fkVal[c]; !set {
					fkVal[c] = v
				}
			}
		}
	}
	return fkVal, true
}

// insertRow tries one INSERT into st under a savepoint and records the row.
func (s *schemaSeeder) insertRow(st *seedTable, fkVal map[string]any, attempt int) bool {
	var cols, exprs []string
	var args []any
	for _, c := range st.cols {
		if c.skip {
			continue
		}
		var v any
		switch {
		case c.name == "tenant_id" && st.hasTn:
			v = s.tenantID
		case fkVal[c.name] != nil:
			v = asText(fkVal[c.name])
		case c.notNull && !c.hasDef:
			v = s.value(c, attempt)
		default:
			continue
		}
		args = append(args, v)
		cols = append(cols, quoteIdent(c.name))
		exprs = append(exprs, fmt.Sprintf("$%d::%s", len(args), c.typ))
	}
	q := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s) RETURNING to_jsonb(%s.*)`,
		quoteIdent(st.name), strings.Join(cols, ","), strings.Join(exprs, ","), quoteIdent(st.name))
	if len(cols) == 0 {
		q = fmt.Sprintf(`INSERT INTO %s DEFAULT VALUES RETURNING to_jsonb(%s.*)`, quoteIdent(st.name), quoteIdent(st.name))
	}
	if _, err := s.tx.ExecContext(s.ctx, "SAVEPOINT seed_row"); err != nil {
		s.t.Fatalf("savepoint: %v", err)
	}
	var raw []byte
	if err := s.tx.QueryRowContext(s.ctx, q, args...).Scan(&raw); err != nil {
		s.lastErr[st.name] = err.Error()
		if _, rerr := s.tx.ExecContext(s.ctx, "ROLLBACK TO SAVEPOINT seed_row"); rerr != nil {
			s.t.Fatalf("rollback to savepoint: %v", rerr)
		}
		return false
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	s.rows[st.name] = m
	return true
}

func (s *schemaSeeder) seedGlobal(st *seedTable) bool {
	if _, busy := s.lastErr["global:"+st.name]; busy {
		return false // already being seeded higher up (FK cycle)
	}
	s.lastErr["global:"+st.name] = "in progress"
	ok := s.trySeed(st, false)
	delete(s.lastErr, "global:"+st.name)
	return ok
}

// seedAll seeds one row in every tenant-scoped table, plus any global row
// they need. It returns the tables it could not seed.
func (s *schemaSeeder) seedAll() []string {
	var pending []*seedTable
	for _, st := range s.tables {
		if st.hasTn && st.name != "tenants" {
			pending = append(pending, st)
		}
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].name < pending[j].name })
	for _, strict := range []bool{true, false} {
		for progress := true; progress; {
			progress = false
			var next []*seedTable
			for _, st := range pending {
				if s.trySeed(st, strict) {
					progress = true
				} else {
					next = append(next, st)
				}
			}
			pending = next
		}
	}
	out := make([]string, 0, len(pending))
	for _, st := range pending {
		out = append(out, st.name+": "+s.lastErr[st.name])
	}
	return out
}

func (s *schemaSeeder) rowExists(table string, row map[string]any) (exists bool, cols map[string]any) {
	st := s.tables[table]
	if len(st.pk) == 0 {
		return false, nil
	}
	var conds []string
	var args []any
	for _, c := range st.pk {
		args = append(args, asText(row[c]))
		conds = append(conds, fmt.Sprintf("%s::text = $%d", quoteIdent(c), len(args)))
	}
	var raw []byte
	err := s.tx.QueryRowContext(s.ctx, fmt.Sprintf(`SELECT to_jsonb(t) FROM %s t WHERE %s`,
		quoteIdent(table), strings.Join(conds, " AND ")), args...).Scan(&raw)
	if err != nil {
		return false, nil
	}
	_ = json.Unmarshal(raw, &cols)
	return true, cols
}

func TestDeleteTenantAndUser_EverySchemaTable(t *testing.T) {
	db := openDeleteTestDB(t)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }() // nothing is left behind

	s := &schemaSeeder{t: t, ctx: ctx, tx: tx, rows: map[string]map[string]any{}, lastErr: map[string]string{}}
	s.tenantID = shared.NewID().String()
	s.userID = shared.NewID().String()
	mustExecTx(t, tx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'fk-delete-test', $2)`, s.tenantID, "fkdel-"+s.tenantID)
	mustExecTx(t, tx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'FK Delete Test')`, s.userID, "fkdel-"+s.userID+"@example.test")
	s.tables = loadSchema(t, ctx, tx)

	if failed := s.seedAll(); len(failed) > 0 {
		t.Fatalf("could not seed %d tenant-scoped tables (extend the seeder):\n  %s", len(failed), strings.Join(failed, "\n  "))
	}
	seeded := 0
	for name, st := range s.tables {
		if st.hasTn && s.rows[name] != nil {
			seeded++
		}
	}
	t.Logf("seeded %d tenant-scoped tables", seeded)
	if len(s.skipped) > 0 {
		t.Logf("not seeded (only the schema owner's functions write them): %s", strings.Join(s.skipped, ", "))
	}
	// A table the seeder may leave empty must not be one whose rows the
	// tenant delete removes or blocks on: no foreign key to tenants, and the
	// rows are kept on purpose.
	for name := range ownerWrittenTables {
		if _, ok := orphanAllowlist[name]; !ok {
			t.Errorf("%s is in ownerWrittenTables but not in orphanAllowlist", name)
		}
		var fks int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint
			WHERE contype = 'f' AND conrelid = $1::regclass AND confrelid = 'tenants'::regclass`, "public."+name).Scan(&fks); err != nil {
			t.Fatalf("foreign keys of %s: %v", name, err)
		}
		if fks != 0 {
			t.Errorf("%s has a foreign key to tenants: seed it (through the owner's functions) instead of listing it in ownerWrittenTables", name)
		}
	}

	// A repository with a branch finding (migration 000238's cascade path):
	// make sure the seeded finding really sits on the seeded branch.
	if s.rows["findings"] == nil || s.rows["findings"]["branch_id"] == nil {
		t.Fatalf("seeded finding has no branch_id; the repository-branch cascade is not exercised")
	}

	userFKs := loadRefFKs(t, db)

	t.Run("delete user keeps authored rows", func(t *testing.T) {
		mustExecTx(t, tx, "SAVEPOINT del_user")
		defer mustExecTx(t, tx, "ROLLBACK TO SAVEPOINT del_user")
		// The person's dashboards go, and their audience with them. Postgres
		// checks every key of a row again when the row was written in the same
		// transaction, as here, so clearing the audience's author after the
		// dashboard went would fail; whether it comes after depends on object
		// numbers. Rows written earlier, as in the product, are not checked.
		mustExecTx(t, tx, `DELETE FROM dashboard_audience WHERE created_by = $1`, s.userID)
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, s.userID); err != nil {
			t.Fatalf("DELETE FROM users: %v", err)
		}
		checkDeferredConstraints(t, tx)
		checked := 0
		for _, f := range userFKs {
			if f.target != "users" || f.delType != "n" {
				continue
			}
			row := s.rows[f.table]
			if row == nil || asText(row[f.cols[0]]) != s.userID {
				continue
			}
			if hasUserCascade(userFKs, f.table) {
				continue // the row itself belongs to the user
			}
			exists, now := s.rowExists(f.table, row)
			if len(s.tables[f.table].pk) == 0 {
				continue
			}
			if !exists {
				// Gone through another cascade path (e.g. its parent row
				// belonged to the user); audit rows must never go.
				if auditTables[f.table] {
					t.Errorf("%s row was deleted with the user; audit rows must stay", f.table)
				}
				continue
			}
			if now[f.cols[0]] != nil {
				t.Errorf("%s.%s still %v after the user was deleted", f.table, f.cols[0], now[f.cols[0]])
			}
			checked++
		}
		if checked < 20 {
			t.Errorf("only %d who-did-it references were checked; the seeder lost coverage", checked)
		}
		for _, tbl := range []string{"asset_state_history", "suppression_rule_audit", "audit_logs", "finding_status_approvals", "suppression_rules", "attachments"} {
			if s.rows[tbl] == nil {
				continue
			}
			if ok, _ := s.rowExists(tbl, s.rows[tbl]); !ok {
				t.Errorf("%s row disappeared with its author", tbl)
			}
		}
	})

	t.Run("delete tenant leaves no orphans", func(t *testing.T) {
		mustExecTx(t, tx, "SAVEPOINT del_tenant")
		defer mustExecTx(t, tx, "ROLLBACK TO SAVEPOINT del_tenant")
		// As TenantRepository.Delete does: without it the result depends on
		// object numbers (organization_delete_lock.go).
		if err := releaseOrganizationReferrers(ctx, tx, s.tenantID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, s.tenantID); err != nil {
			t.Fatalf("DELETE FROM tenants: %v", err)
		}
		checkDeferredConstraints(t, tx)
		names := make([]string, 0, len(s.tables))
		for name := range s.tables {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if !s.tables[name].hasTn {
				continue
			}
			var n int
			if err := tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE tenant_id::text = $1`, quoteIdent(name)), s.tenantID).Scan(&n); err != nil {
				t.Fatalf("count %s: %v", name, err)
			}
			if _, keep := orphanAllowlist[name]; keep {
				continue
			}
			if n != 0 {
				t.Errorf("%s still has %d rows of the deleted tenant", name, n)
			}
		}
	})
}

// checkDeferredConstraints runs the checks a commit would run: the test rolls
// back, so a deferred foreign key would otherwise never be checked.
func checkDeferredConstraints(t *testing.T, tx *sql.Tx) {
	t.Helper()
	if _, err := tx.ExecContext(context.Background(), `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatalf("a constraint checked at commit fails: %v", err)
	}
}

func hasUserCascade(fks []refFK, table string) bool {
	for _, f := range fks {
		if f.table == table && f.target == "users" && f.delType == "c" {
			return true
		}
	}
	return false
}

func TestAssetStateHistory_AuditTriggers(t *testing.T) {
	db := openDeleteTestDB(t)
	ctx := context.Background()

	// seed returns a tenant with an asset, a user, and one fresh history row
	// written by that user.
	seed := func(t *testing.T, tx *sql.Tx) (tenantID, userID, historyID string) {
		t.Helper()
		tenantID = shared.NewID().String()
		userID = shared.NewID().String()
		mustExecTx(t, tx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'audit-trigger', $2)`, tenantID, "audtrg-"+tenantID)
		mustExecTx(t, tx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Audit Trigger')`, userID, "audtrg-"+userID+"@example.test")
		var assetID string
		if err := tx.QueryRowContext(ctx, `INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, $2, 'host') RETURNING id`,
			tenantID, "h-"+tenantID).Scan(&assetID); err != nil {
			t.Fatalf("insert asset: %v", err)
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO asset_state_history (tenant_id, asset_id, change_type, source, changed_by, changed_at)
			VALUES ($1, $2, 'appeared', 'manual', $3, now()) RETURNING id`, tenantID, assetID, userID).Scan(&historyID); err != nil {
			t.Fatalf("insert history: %v", err)
		}
		return tenantID, userID, historyID
	}
	inTxOn := func(t *testing.T, conn *sql.DB, fn func(tx *sql.Tx)) {
		t.Helper()
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer func() { _ = tx.Rollback() }()
		fn(tx)
	}
	inTx := func(t *testing.T, fn func(tx *sql.Tx)) { t.Helper(); inTxOn(t, db, fn) }
	mustFail := func(t *testing.T, tx *sql.Tx, want, q string, args ...any) {
		t.Helper()
		mustExecTx(t, tx, "SAVEPOINT expect_fail")
		_, err := tx.ExecContext(ctx, q, args...)
		mustExecTx(t, tx, "ROLLBACK TO SAVEPOINT expect_fail")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got err %v, want it to contain %q", q, err, want)
		}
	}

	t.Run("direct delete of a recent row is refused", func(t *testing.T) {
		inTx(t, func(tx *sql.Tx) {
			_, _, id := seed(t, tx)
			mustFail(t, tx, "less than 30 days old", `DELETE FROM asset_state_history WHERE id = $1`, id)
		})
	})
	t.Run("direct update is refused", func(t *testing.T) {
		inTx(t, func(tx *sql.Tx) {
			_, _, id := seed(t, tx)
			mustFail(t, tx, "immutable", `UPDATE asset_state_history SET reason = 'edited' WHERE id = $1`, id)
		})
	})
	t.Run("clearing changed_by of an existing user is refused", func(t *testing.T) {
		inTx(t, func(tx *sql.Tx) {
			_, _, id := seed(t, tx)
			mustFail(t, tx, "immutable", `UPDATE asset_state_history SET changed_by = NULL WHERE id = $1`, id)
		})
	})
	t.Run("deleting the tenant removes its recent history", func(t *testing.T) {
		inTx(t, func(tx *sql.Tx) {
			tenantID, _, id := seed(t, tx)
			mustExecTx(t, tx, `DELETE FROM tenants WHERE id = $1`, tenantID)
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM asset_state_history WHERE id = $1`, id).Scan(&n); err != nil {
				t.Fatalf("count: %v", err)
			}
			if n != 0 {
				t.Fatalf("history row survived its tenant")
			}
		})
	})
	// Postgres fires the tenant's cascade triggers in trigger-name order,
	// which follows OIDs. On a fresh database assets go first, so the asset
	// check of migration 000169 happened to let the history through; on an
	// older database (or after the assets FK is recreated) the history row
	// is reached while its asset still exists. Recreate the assets FK to get
	// that order and check the delete does not depend on it.
	t.Run("deleting the tenant does not depend on cascade order", func(t *testing.T) {
		// Recreating the FK is DDL: the schema owner, not the app role.
		inTxOn(t, testdb.OpenMigrator(t), func(tx *sql.Tx) {
			// The ALTER locks assets and tenants, which concurrently running
			// packages use all the time: take both up front, never waiting
			// while holding one, or the ALTER deadlocks with them.
			testdb.LockForDDL(t, ctx, tx, "tenants", "assets")
			mustExecTx(t, tx, `ALTER TABLE assets DROP CONSTRAINT assets_tenant_id_fkey,
				ADD CONSTRAINT assets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE`)
			tenantID, _, _ := seed(t, tx)
			mustExecTx(t, tx, `DELETE FROM tenants WHERE id = $1`, tenantID)
		})
	})
	t.Run("deleting the user keeps the row with no actor", func(t *testing.T) {
		inTx(t, func(tx *sql.Tx) {
			_, userID, id := seed(t, tx)
			mustExecTx(t, tx, `DELETE FROM users WHERE id = $1`, userID)
			var changedBy sql.NullString
			var changeType string
			if err := tx.QueryRowContext(ctx, `SELECT changed_by, change_type FROM asset_state_history WHERE id = $1`, id).Scan(&changedBy, &changeType); err != nil {
				t.Fatalf("history row gone after deleting its user: %v", err)
			}
			if changedBy.Valid || changeType != "appeared" {
				t.Fatalf("got changed_by=%v change_type=%s, want NULL/appeared", changedBy, changeType)
			}
		})
	})
}

// TestDeletedAuthor_RowsStillLoad: suppression_rules.requested_by,
// finding_status_approvals.requested_by and attachments.uploaded_by were
// NOT NULL and are SET NULL now. The repositories must still read such rows
// (they scanned into a plain string, which fails on NULL).
func TestDeletedAuthor_RowsStillLoad(t *testing.T) {
	db := openDeleteTestDB(t)
	ctx := context.Background()
	pdb := &DB{DB: db}

	tenantID := shared.NewID()
	userID := shared.NewID()
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	mustExec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'deleted-author', $2)`, tenantID.String(), "delauth-"+tenantID.String())
	t.Cleanup(func() {
		// Deleting the tenant is itself part of what migration 000242 fixed.
		if _, err := db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenantID.String()); err != nil {
			t.Errorf("cleanup tenant: %v", err)
		}
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, userID.String())
	})
	mustExec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'Deleted Author')`, userID.String(), "delauth-"+userID.String()+"@example.test")

	var findingID, ruleID, approvalID, attachmentID string
	if err := db.QueryRowContext(ctx, `INSERT INTO findings (tenant_id, source, tool_name, message, severity, fingerprint)
		VALUES ($1, 'sast', 'semgrep', 'x', 'high', $2) RETURNING id`, tenantID.String(), "fp-"+tenantID.String()).Scan(&findingID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO suppression_rules (tenant_id, name, rule_id, suppression_type, status, requested_by)
		VALUES ($1, 'r', 'rule-1', 'false_positive', 'pending', $2) RETURNING id`, tenantID.String(), userID.String()).Scan(&ruleID); err != nil {
		t.Fatalf("insert suppression rule: %v", err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, justification)
		VALUES ($1, $2, 'false_positive', $3, 'because') RETURNING id`, tenantID.String(), findingID, userID.String()).Scan(&approvalID); err != nil {
		t.Fatalf("insert approval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO attachments (tenant_id, filename, content_type, size, storage_key, uploaded_by, context_type, context_id)
		VALUES ($1, 'e.txt', 'text/plain', 1, $2, $3, 'finding', $4) RETURNING id`, tenantID.String(), "k-"+tenantID.String(), userID.String(), findingID).Scan(&attachmentID); err != nil {
		t.Fatalf("insert attachment: %v", err)
	}

	mustExec(`DELETE FROM users WHERE id = $1`, userID.String())

	rule, err := NewSuppressionRepository(pdb).FindByID(ctx, tenantID, shared.MustIDFromString(ruleID))
	if err != nil || rule == nil {
		t.Fatalf("load suppression rule: %v", err)
	}
	if !rule.RequestedBy().IsZero() {
		t.Errorf("rule requested_by = %s, want zero", rule.RequestedBy())
	}
	rules, err := NewSuppressionRepository(pdb).FindPendingByTenant(ctx, tenantID)
	if err != nil || len(rules) != 1 {
		t.Fatalf("list suppression rules: %d, %v", len(rules), err)
	}
	approval, err := NewFindingApprovalRepository(pdb).GetByTenantAndID(ctx, tenantID, shared.MustIDFromString(approvalID))
	if err != nil {
		t.Fatalf("load approval: %v", err)
	}
	if !approval.RequestedBy.IsZero() {
		t.Errorf("approval requested_by = %s, want zero", approval.RequestedBy)
	}
	attRepo := NewAttachmentRepository(pdb)
	att, err := attRepo.GetByID(ctx, tenantID, shared.MustIDFromString(attachmentID))
	if err != nil {
		t.Fatalf("load attachment: %v", err)
	}
	if !att.UploadedBy().IsZero() {
		t.Errorf("attachment uploaded_by = %s, want zero", att.UploadedBy())
	}
	if list, err := attRepo.ListByContext(ctx, tenantID, "finding", findingID); err != nil || len(list) != 1 {
		t.Fatalf("list attachments: %d, %v", len(list), err)
	}
}
