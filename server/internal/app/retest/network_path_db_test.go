package retest_test

// docs/specs/proxy-pool-destination.md, R17 to R19: a retest that finds
// nothing on an internal target says something about the finding only when it
// went there the way the scan went that last saw it.

import (
	"context"
	"strings"
	"testing"

	retestapp "github.com/openctemio/openctem/server/internal/app/retest"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	differentPath = "This retest took another network path than the scan that last saw the finding, so it does not prove a fix."
	unknownPath   = "It is not known whether this retest took the same network path as the scan that last saw the finding, so it does not prove a fix."
)

// seenBy makes the finding's last sighting the report of a finished job that
// took the given path ("" when none was recorded).
func (fx *fixture) seenBy(f shared.ID, path string) {
	fx.t.Helper()
	sensor, cmd, report := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	fx.exec(`INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, health, execution_mode) VALUES ($1::uuid, $2, $1::text, $1::text, 'p', 'active', 'unknown', 'daemon')`, sensor, fx.tenant.String())
	fx.exec(`INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload, lease_epoch, network_path, network_path_epoch)
		VALUES ($1, $2, $3, 'scan', 'completed', '{}', 1, NULLIF($4::text, ''), CASE WHEN $4::text <> '' THEN 1 END)`, cmd, fx.tenant.String(), sensor, path)
	fx.exec(`INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, command_id, state, media_type, header_digest, tool_name, expires_at, committed_at)
		VALUES (gen_random_uuid(), $1, $2, $3, $4, 'completed', 'application/vnd.ctis+json', 'd', 't', now(), now())`, fx.tenant.String(), sensor, report, cmd)
	fx.exec(`UPDATE findings SET scan_id = $2 WHERE id = $1`, f.String(), report)
}

func (fx *fixture) took(cmd *shared.ID, path string) {
	fx.t.Helper()
	fx.exec(`UPDATE commands SET lease_epoch = 1, network_path = NULLIF($2::text, ''), network_path_epoch = CASE WHEN $2::text <> '' THEN 1 END WHERE id = $1`,
		cmd.String(), path)
}

func TestRetestDB_AnotherNetworkPathProvesNoFix(t *testing.T) {
	const (
		direct   = "direct"
		pool     = "all:11111111-1111-4111-8111-111111111111"
		other    = "all:22222222-2222-4222-8222-222222222222"
		internet = "public:11111111-1111-4111-8111-111111111111"
		internal = "10.20.30.40"
		public   = "203.0.113.9"
	)
	for name, c := range map[string]struct {
		address            string // known of the finding's host, "" for none
		seen, check, reach string
		hadPool, otherOrg  bool // otherOrg: only another organization had one
		found              bool // the retest finds the problem again
		says               string
		withoutID          bool // no report of the last sighting is left
	}{
		"same path, direct":                    {address: internal, seen: direct, check: direct, reach: direct, hadPool: true},
		"same path, through the pool":          {address: internal, seen: pool, check: pool, reach: pool, hadPool: true},
		"a pool for public targets only":       {address: internal, seen: direct, check: internet, reach: internet, hadPool: true},
		"direct, then through a pool":          {address: internal, seen: direct, check: pool, reach: pool, hadPool: true, says: differentPath},
		"through a pool, then direct":          {address: internal, seen: pool, check: direct, reach: direct, hadPool: true, says: differentPath},
		"through another pool":                 {address: internal, seen: pool, check: other, reach: other, hadPool: true, says: differentPath},
		"only the reachability probe differs":  {address: internal, seen: direct, check: direct, reach: pool, hadPool: true, says: differentPath},
		"path of the scan not recorded":        {address: internal, check: direct, reach: direct, hadPool: true, says: unknownPath},
		"path of the retest not recorded":      {address: internal, seen: direct, hadPool: true, says: unknownPath},
		"report of the scan is gone":           {address: internal, check: direct, reach: direct, hadPool: true, withoutID: true, says: unknownPath},
		"a name without a known address":       {seen: direct, check: pool, reach: pool, hadPool: true, says: differentPath},
		"public address, another path":         {address: public, seen: direct, check: pool, reach: pool, hadPool: true},
		"never a pool, nothing recorded":       {address: internal},
		"never a pool, retest recorded":        {address: internal, check: direct, reach: direct},
		"never a pool, no report left":         {address: internal, withoutID: true},
		"only another organization had a pool": {address: internal, otherOrg: true},
		"another path, still there":            {address: internal, seen: direct, check: pool, reach: pool, hadPool: true, found: true},
	} {
		for _, trigger := range []retestdom.Trigger{retestdom.TriggerManual, retestdom.TriggerAuto, retestdom.TriggerProofOfFix} {
			t.Run(name+", "+string(trigger), func(t *testing.T) {
				fx := newFixture(t)
				svc := fx.service()
				fx.autoResolve(true)
				f := fx.newFinding(fx.asset, "confirmed", "tpl-path")
				if !c.withoutID {
					fx.seenBy(f, c.seen)
				}
				if c.hadPool {
					fx.exec(`INSERT INTO tenants_with_proxy_pools (tenant_id) VALUES ($1)`, fx.tenant.String())
				}
				if c.otherOrg {
					o := newFixture(t)
					o.exec(`INSERT INTO tenants_with_proxy_pools (tenant_id) VALUES ($1)`, o.tenant.String())
				}
				in := retestapp.RequestInput{TenantID: fx.tenant, FindingID: f, Trigger: trigger}
				if trigger == retestdom.TriggerManual {
					user := fx.user
					in.RequestedBy = &user
				}
				rt, err := svc.Request(context.Background(), in)
				if err != nil {
					t.Fatal(err)
				}
				// After the request: the target gate is not what is tested here.
				if c.address != "" {
					fx.exec(`UPDATE assets SET properties = jsonb_build_object('ip_addresses', jsonb_build_array($2::text)) WHERE id = $1`, fx.asset.String(), c.address)
				}
				fx.took(rt.CheckCommandID, c.check)
				fx.took(rt.ReachCommandID, c.reach)
				if c.found {
					fx.finish(rt.CheckCommandID, "detected", "still there")
				} else {
					fx.finishAttempt(rt.CheckCommandID, "not_detected", "https://shop.example.com/admin", 404)
				}
				fx.finish(rt.ReachCommandID, "detected", "target answered")
				svc.OnCommandFinished(context.Background(), fx.tenant, *rt.ReachCommandID)

				got := fx.retest(rt.ID)
				status, _, _ := fx.findingState(f)
				var reason, validation string
				if err := fx.db.QueryRowContext(t.Context(), `SELECT COALESCE(a.changes->>'reason', ''), COALESCE(f.validation_outcome, '')
					FROM finding_activities a JOIN findings f ON f.id = a.finding_id
					WHERE a.finding_id = $1 AND a.activity_type = 'retest_completed'`, f.String()).Scan(&reason, &validation); err != nil {
					t.Fatal(err)
				}
				switch {
				case c.found:
					if got.Outcome != retestdom.OutcomeStillVulnerable || validation != "reproducible" {
						t.Fatalf("retest = %+v, want still vulnerable", got)
					}
				case c.says != "" && trigger.IsSystem():
					if got.Outcome != retestdom.OutcomeInconclusive || got.ReasonCode != "network_path" || status != "confirmed" || validation != "" {
						t.Fatalf("retest = %+v, finding %s, validation %q, want inconclusive and unchanged", got, status, validation)
					}
				default:
					if got.Outcome != retestdom.OutcomeConfirmedFixed || status != "resolved" {
						t.Fatalf("retest = %+v, finding %s, want a confirmed fix", got, status)
					}
				}
				if c.says != "" && !strings.HasPrefix(reason, c.says) {
					t.Fatalf("reason = %q, want it to begin with %q", reason, c.says)
				}
				if c.says == "" && strings.Contains(reason, "network path") {
					t.Fatalf("reason = %q, want nothing about the path", reason)
				}
			})
		}
	}
}
