package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
)

func TestUpgradeNotice(t *testing.T) {
	if scoring.PriorityModelVersion != 3 {
		t.Fatal("the count is about model 3: replace priority_model_3.sql or remove it with the next model")
	}
	notice := func(db *sql.DB, limit time.Duration) string {
		var out strings.Builder
		priorityModelNotice(t.Context(), db, limit, func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) })
		return out.String()
	}
	if got := notice(testdb.EmptyDatabase(t, "model_notice_empty"), time.Minute); got != "" {
		t.Errorf("a new installation is told %q, want nothing", got)
	}

	db := testdb.PrivateDatabase(t, "model_notice", "../../migrations")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM scoring_changes WHERE model_version = 3 AND source = 'platform_model'`)
	exec(`INSERT INTO tenants (id, name, slug) SELECT md5('t' || i)::uuid, 'Secret name ' || i, 'notice-' || i FROM generate_series(1, 3) i`)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status, exposure, is_internet_accessible, criticality)
		SELECT md5('a' || i)::uuid, md5('t' || i)::uuid, 'secret-host-' || i, 'domain', 'active', 'private', i < 3, 'medium' FROM generate_series(1, 3) i`)
	// Organization 1: one high finding due in 100 days, one without a due date, one closed, one set by hand.
	// Organization 2: one known exploited. Organization 3: its asset was not reached.
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, title, message, severity, status, fingerprint, is_in_kev,
			priority_class, priority_class_override, sla_deadline, first_detected_at)
		SELECT gen_random_uuid(), md5('t' || o)::uuid, md5('a' || o)::uuid, 'sca', 'x', 'secret title', 'm', 'high', st, 'f' || row_number() OVER (), kev,
			'P2', hand, now() + make_interval(days => due), now() - interval '90 days'
		FROM (VALUES (1, 'new', false, false, 100), (1, 'new', false, false, NULL), (1, 'resolved', false, false, NULL), (1, 'new', false, true, NULL),
			(2, 'confirmed', true, false, 100), (3, 'new', false, false, 100)) v(o, st, kev, hand, due)`)

	got := notice(db, time.Minute)
	for _, want := range []string{"P2 to P1: 2", "P1 to P0: 1", "2 organizations", "2 due dates", "1 finding"} {
		if !strings.Contains(got, want) {
			t.Errorf("notice lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(strings.ToLower(got), "secret") {
		t.Errorf("the notice names somebody:\n%s", got)
	}
	if got := notice(db, time.Nanosecond); !strings.Contains(got, "could not be counted") {
		t.Errorf("out of time: %q", got)
	}
	exec(`ALTER TABLE threat_model_threats RENAME TO gone`)
	if got := notice(db, time.Minute); !strings.Contains(got, "could not be counted") || strings.Contains(got, "threat_model") {
		t.Errorf("older schema: %q", got)
	}
	exec(`INSERT INTO scoring_changes (kind, source, model_version, summary) VALUES ('finding_priority', 'platform_model', 3, 'x')`)
	if got := notice(db, time.Minute); got != "" {
		t.Errorf("the model already runs, told %q", got)
	}
}
