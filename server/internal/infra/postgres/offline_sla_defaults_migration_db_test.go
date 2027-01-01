package postgres_test

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The upgrade adds sensor.offline and sla_warning to the channels whose list
// the product wrote, and leaves a list a person changed
// (docs/specs/silent-sensor-notices.md, R2).
func TestOfflineAndSLAWarningBecomeDefaultsOnUntouchedChannelsOnly(t *testing.T) {
	const dir = "../../../migrations"
	version := testdb.MigrationVersion(t, dir, "offline_and_sla_warning_defaults")
	db := testdb.EmptyDatabase(t, "offline_sla_defaults")
	testdb.Migrate(t, db, dir, 0, version-1, false)

	tenantID := shared.NewID().String()
	silenceExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'Defaults', $1::uuid::text)`, tenantID)

	const firstList = `["security_alert","new_finding","new_exposure","sla_breach","finding_assigned","workflow_notification","approval_requested","finding_priority_escalated"]`
	const firstListUpgraded = `["security_alert","new_finding","new_exposure","sla_breach","finding_assigned","workflow_notification","approval_requested","finding_priority_escalated","attack_surface_digest","scoring_change_applied","emerging_threat","emerging_threat_digest"]`
	const latestList = `["new_finding","new_exposure","attack_surface_digest","coverage_gap","finding_held_critical","sla_breach","finding_assigned","workflow_notification","approval_requested","finding_priority_escalated","scoring_change_applied","emerging_threat","emerging_threat_digest","ci.schedule_missed","ci.coverage_regression","ci.runner_outdated","scan.schedule_missed","ci.break_glass","ci.gate_reopened","ci.token_refusals","ci.ungated_merge","ci.new_repository_group"]`
	channels := map[string]struct {
		list string
		gets bool
	}{
		"latest default":          {latestList, true},
		"oldest default":          {firstList, true},
		"oldest, upgraded":        {firstListUpgraded, true},
		"column default":          {`["security_alert","new_finding","new_exposure"]`, true},
		"one event taken off":     {`["new_finding","new_exposure","sla_breach"]`, false},
		"one event added":         {latestList[:len(latestList)-1] + `,"new_asset"]`, false},
		"findings only by choice": {`["new_finding"]`, false},
		"nothing":                 {`[]`, false},
	}
	ids := map[string]string{}
	for name, c := range channels {
		id := shared.NewID().String()
		ids[name] = id
		silenceExec(t, db, `INSERT INTO integrations (id, tenant_id, name, category, provider, auth_type)
			VALUES ($1, $2, $3, 'notification', 'webhook', 'token')`, id, tenantID, name)
		silenceExec(t, db, `INSERT INTO integration_notification_extensions (integration_id, enabled_event_types)
			VALUES ($1, $2)`, id, c.list)
	}

	testdb.Migrate(t, db, dir, version, version, false)

	for name, c := range channels {
		got := channelEvents(t, db, ids[name])
		for _, et := range []string{"sensor.offline", "sla_warning"} {
			if slices.Contains(got, et) != c.gets {
				t.Errorf("%s: %s present = %v, want %v", name, et, !c.gets, c.gets)
			}
		}
	}

	testdb.Migrate(t, db, dir, version, version, true)
	if got := channelEvents(t, db, ids["column default"]); len(got) != 3 {
		t.Errorf("down did not restore the list: %v", got)
	}
}

func channelEvents(t *testing.T, db *sql.DB, id string) []string {
	t.Helper()
	var out []string
	if err := db.QueryRowContext(t.Context(), `SELECT ARRAY(SELECT jsonb_array_elements_text(enabled_event_types))
		FROM integration_notification_extensions WHERE integration_id = $1`, id).Scan(pq.Array(&out)); err != nil {
		t.Fatal(err)
	}
	return out
}
