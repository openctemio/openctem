package integration

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// sensorInventoryEnv scans one repository with a sensor and runs the
// version matcher after every report.
type sensorInventoryEnv struct {
	*pkgMatchEnv
	rig      *v2Rig
	branches *postgres.BranchRepository
	tn       v2Tenant
}

func newSensorInventoryEnv(t *testing.T) *sensorInventoryEnv {
	t.Helper()
	e := &sensorInventoryEnv{pkgMatchEnv: newPkgMatchEnv(t), rig: newV2Rig(t, ingest.DefaultBlindingGuard())}
	e.branches = postgres.NewBranchRepository(e.pdb)
	e.tn = e.sensorTenant()
	return e
}

// sensorTenant is an organization with a sensor and version matching on.
func (e *sensorInventoryEnv) sensorTenant() v2Tenant {
	e.t.Helper()
	tn := e.rig.newTenant("trivy")
	_, err := e.pdb.ExecContext(context.Background(), `UPDATE tenants SET settings = (SELECT settings FROM tenants WHERE id = $2) WHERE id = $1`,
		tn.tenant.String(), e.tenant("sensor-inv", true).String())
	require.NoError(e.t, err)
	return tn
}

func (e *sensorInventoryEnv) report(tn v2Tenant, br *ctis.BranchInfo, version string) *ctis.Report {
	return &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "trivy"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Branch: br},
		Assets:   []ctis.Asset{{ID: "repo", Type: ctis.AssetTypeRepository, Value: tn.repo}},
		Dependencies: []ctis.Dependency{{ID: "p", PURL: e.purl(version), Name: e.pkgName, AssetRef: "repo",
			Locations: []ctis.DependencyLocation{{Path: "package-lock.json"}}}}}
}

func (e *sensorInventoryEnv) repoID(tn v2Tenant) shared.ID {
	e.t.Helper()
	var id string
	require.NoError(e.t, e.pdb.QueryRowContext(context.Background(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = $2`, tn.tenant.String(), tn.repo).Scan(&id))
	return shared.MustIDFromString(id)
}

func (e *sensorInventoryEnv) match(tn v2Tenant) {
	e.t.Helper()
	e.svc.SoftwareChanged(tn.tenant, []shared.ID{e.repoID(tn)})
	e.run()
}

// scan ingests a report of the sensor, bound to no command, and matches.
func (e *sensorInventoryEnv) scan(tn v2Tenant, br *ctis.BranchInfo, version string) *ingest.Output {
	e.t.Helper()
	tid := tn.tenant
	out, err := e.rig.svc.Ingest(context.Background(), &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker,
		Status: sensor.SensorStatusActive}, ingest.Input{Report: e.report(tn, br, version)})
	require.NoError(e.t, err)
	require.Empty(e.t, out.Errors)
	e.match(tn)
	return out
}

// scanBound sends the report of a finished command, the packages in its
// second segment.
func (e *sensorInventoryEnv) scanBound(tn v2Tenant, br *ctis.BranchInfo, version string) {
	e.t.Helper()
	cmd := e.rig.boundScanCommand(tn, "trivy", tn.repo)
	first, second := e.report(tn, br, version), e.report(tn, br, version)
	first.Dependencies = nil
	second.Metadata = first.Metadata
	rep := e.rig.openAs(tn, shared.NewID().String(), "worker", &cmd, first)
	e.rig.put(tn, rep, 0, first)
	e.rig.process(rep, 0)
	e.rig.put(tn, rep, 1, second)
	e.rig.process(rep, 1)
	require.True(e.t, e.rig.commit(tn, rep, 2))
	e.match(tn)
}

func (e *sensorInventoryEnv) versions(tn v2Tenant) []string {
	e.t.Helper()
	rows, err := e.pdb.QueryContext(context.Background(), `SELECT v.raw FROM asset_software s JOIN software_versions v ON v.id = s.software_version_id
		WHERE s.tenant_id = $1 AND s.product_id = $2 AND s.superseded_at IS NULL ORDER BY 1`, tn.tenant.String(), e.productID)
	require.NoError(e.t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		require.NoError(e.t, rows.Scan(&v))
		out = append(out, v)
	}
	require.NoError(e.t, rows.Err())
	return out
}

func (e *sensorInventoryEnv) status(tn v2Tenant) string {
	e.t.Helper()
	got := e.findings(tn.tenant)
	require.Len(e.t, got, 1)
	return got[0].Status
}

func (e *sensorInventoryEnv) defaultBranch(tn v2Tenant) (string, branch.DefaultSource) {
	e.t.Helper()
	b, err := e.branches.GetDefaultBranch(context.Background(), e.repoID(tn))
	require.NoError(e.t, err)
	return b.Name(), b.DefaultSource()
}

// setDefault records a default branch the way source does it.
func (e *sensorInventoryEnv) setDefault(tn v2Tenant, name string, source branch.DefaultSource) {
	e.t.Helper()
	ctx, repo := context.Background(), e.repoID(tn)
	b, err := e.branches.GetByName(ctx, repo, name)
	if err != nil {
		b, err = branch.NewBranch(repo, name, branch.TypeOther)
		require.NoError(e.t, err)
		require.NoError(e.t, e.branches.Create(ctx, b))
	}
	require.NoError(e.t, e.branches.SetDefaultBranch(ctx, repo, b.ID(), source))
}

// The package list of a repository follows its default branch in sensor
// scans too (docs/architecture/software-components.md).
func TestSensorInventoryFollowsDefaultBranch(t *testing.T) {
	const affected, fixed = "1.4.2", "2.1.0"
	mainBranch := &ctis.BranchInfo{Name: "main", IsDefaultBranch: true}
	feature := &ctis.BranchInfo{Name: "feature/x"}
	claimsDefault := &ctis.BranchInfo{Name: "feature/x", IsDefaultBranch: true}

	for _, mode := range []string{"automatic", "review"} {
		for _, bound := range []bool{false, true} {
			name := mode + "/unbound"
			if bound {
				name = mode + "/command in two segments"
			}
			t.Run(name, func(t *testing.T) {
				e := newSensorInventoryEnv(t)
				if mode == "review" {
					e.svc.SetClosureSettings(reviewClosing{})
				}
				send := func(br *ctis.BranchInfo, version string) {
					t.Helper()
					if bound {
						e.scanBound(e.tn, br, version)
						return
					}
					e.scan(e.tn, br, version)
				}
				other := e.sensorTenant()
				e.scan(other, mainBranch, affected)

				send(mainBranch, affected)
				require.Equal(t, "new", e.status(e.tn))
				for _, br := range []*ctis.BranchInfo{feature, claimsDefault} {
					send(br, fixed)
					require.Equal(t, "new", e.status(e.tn), "a scan of another branch closed it; package list %v", e.versions(e.tn))
					require.Equal(t, []string{affected}, e.versions(e.tn))
					pending, _, _ := e.proposals(e.tn.tenant)
					require.Zero(t, pending)
				}
				// The default branch still replaces the list and closes.
				send(mainBranch, fixed)
				require.Equal(t, []string{fixed}, e.versions(e.tn))
				if mode == "automatic" {
					require.Equal(t, "resolved", e.status(e.tn))
				} else {
					require.Equal(t, "new", e.status(e.tn))
					pending, _, _ := e.proposals(e.tn.tenant)
					require.Equal(t, 1, pending)
				}
				require.Equal(t, []string{affected}, e.versions(other))
				require.Equal(t, "new", e.status(other))
			})
		}
	}

	t.Run("the result says what was left out", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		require.Empty(t, e.scan(e.tn, mainBranch, affected).PackagesNote)
		out := e.scan(e.tn, feature, fixed)
		require.Equal(t, 1, out.PackagesNotRecorded)
		require.NotEmpty(t, out.PackagesNote)
	})

	t.Run("an older report leaves the list alone and closes nothing", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		tid := e.tn.tenant
		send := func(at time.Time, version, rule string) *ingest.Output {
			t.Helper()
			r := e.report(e.tn, mainBranch, version)
			r.Metadata.GeneratedAt, r.Metadata.CoverageType = at, ctis.CoverageFull
			r.Findings = []ctis.Finding{{Type: ctis.FindingTypeVulnerability, Title: rule, Severity: ctis.SeverityHigh,
				RuleID: rule, AssetRef: "repo"}}
			out, err := e.rig.svc.Ingest(context.Background(), &sensor.Sensor{ID: e.tn.sensor, TenantID: &tid,
				Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}, ingest.Input{Report: r})
			require.NoError(t, err)
			require.Empty(t, out.Errors)
			e.match(e.tn)
			return out
		}
		status := func(where string, arg any) string {
			t.Helper()
			var s string
			require.NoError(t, e.pdb.QueryRowContext(context.Background(),
				`SELECT status FROM findings WHERE tenant_id = $1 AND `+where, tid.String(), arg).Scan(&s))
			return s
		}
		require.Empty(t, send(time.Now().UTC(), affected, "RULE-NEW").PackagesNote)
		require.Equal(t, "new", status("tool_name = $2", "version-match"))

		// The older list names the fixed version: taken, it would close the
		// match and queue nothing back.
		out := send(time.Now().UTC().Add(-24*time.Hour), fixed, "RULE-OLD")
		require.Equal(t, []string{affected}, e.versions(e.tn))
		require.Equal(t, 1, out.PackagesNotRecorded)
		require.Contains(t, out.PackagesNote, "older than the list of")
		require.Equal(t, "new", status("tool_name = $2", "version-match"), "the older list closed the match")
		require.Equal(t, "new", status("rule_id = $2", "RULE-OLD"), "a finding of the older report is taken")
		require.Equal(t, "new", status("rule_id = $2", "RULE-NEW"), "the older report closed a newer finding")
		pending, _, _ := e.proposals(tid)
		require.Zero(t, pending)

		// The same list, newer, does replace it and closes the match.
		send(time.Now().UTC(), fixed, "RULE-NEW")
		require.Equal(t, []string{fixed}, e.versions(e.tn))
		require.Equal(t, "resolved", status("tool_name = $2", "version-match"))
	})

	t.Run("a report that runs again only adds, and only when it is not older", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		tid := e.tn.tenant
		send := func(at time.Time, version string, again bool) *ingest.Output {
			t.Helper()
			r := e.report(e.tn, mainBranch, version)
			r.Metadata.GeneratedAt, r.Metadata.CoverageType = at, ctis.CoverageFull
			out, err := e.rig.svc.Ingest(context.Background(), &sensor.Sensor{ID: e.tn.sensor, TenantID: &tid,
				Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
				ingest.Input{Report: r, Options: ingest.Options{RanAgain: again}})
			require.NoError(t, err)
			require.Empty(t, out.Errors)
			return out
		}
		proof := func() time.Time {
			t.Helper()
			var at time.Time
			require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT complete_observed_at FROM asset_package_lists
				WHERE tenant_id = $1 AND asset_id = $2`, tid.String(), e.repoID(e.tn).String()).Scan(&at))
			return at
		}
		known := time.Now().UTC().Add(-time.Hour)
		send(known, affected, false)
		before := proof()

		out := send(known.Add(-24*time.Hour), fixed, true)
		require.Equal(t, []string{affected}, e.versions(e.tn), "an older report added its package")
		require.Equal(t, 1, out.PackagesNotRecorded)
		require.Contains(t, out.PackagesNote, "older than the list of")

		send(known.Add(time.Minute), fixed, true)
		require.ElementsMatch(t, []string{affected, fixed}, e.versions(e.tn), "it adds and removes nothing")
		require.Equal(t, before, proof(), "a report that runs again proves nothing")
	})

	t.Run("the first default comes from a report, once", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		e.scan(e.tn, mainBranch, affected)
		name, source := e.defaultBranch(e.tn)
		require.Equal(t, "main", name)
		require.Equal(t, branch.DefaultSourceInferred, source)
		require.True(t, source.Replaceable())
		e.scan(e.tn, claimsDefault, fixed)
		name, _ = e.defaultBranch(e.tn)
		require.Equal(t, "main", name)
		require.Equal(t, "new", e.status(e.tn))
	})

	for _, source := range []branch.DefaultSource{branch.DefaultSourceConnection, branch.DefaultSourceAdmin} {
		t.Run("a report does not swap a default set by "+string(source), func(t *testing.T) {
			e := newSensorInventoryEnv(t)
			_, err := e.pdb.ExecContext(context.Background(), `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`,
				shared.NewID().String(), e.tn.tenant.String(), e.tn.repo)
			require.NoError(t, err)
			_, err = e.pdb.ExecContext(context.Background(), `INSERT INTO asset_repositories (asset_id) VALUES ($1)`, e.repoID(e.tn).String())
			require.NoError(t, err)
			e.setDefault(e.tn, "main", source)
			out := e.scan(e.tn, claimsDefault, affected)
			name, got := e.defaultBranch(e.tn)
			require.Equal(t, "main", name)
			require.Equal(t, source, got)
			require.Empty(t, e.versions(e.tn))
			require.Equal(t, 1, out.PackagesNotRecorded)
		})
	}

	t.Run("no known default: added, nothing removed", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		e.scan(e.tn, feature, affected)
		require.Equal(t, "new", e.status(e.tn))
		out := e.scan(e.tn, &ctis.BranchInfo{Name: "feature/y"}, fixed)
		require.Equal(t, []string{affected, fixed}, e.versions(e.tn))
		require.Equal(t, "new", e.status(e.tn))
		require.Zero(t, out.PackagesNotRecorded)
		require.NotEmpty(t, out.PackagesNote)
	})

	t.Run("a person makes another branch the default", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		e.scan(e.tn, mainBranch, affected)
		e.setDefault(e.tn, "feature/x", branch.DefaultSourceAdmin)
		e.scan(e.tn, feature, fixed)
		require.Equal(t, []string{fixed}, e.versions(e.tn))
		require.Equal(t, "resolved", e.status(e.tn))
		e.scan(e.tn, mainBranch, affected)
		require.Equal(t, []string{fixed}, e.versions(e.tn))
	})

	t.Run("a report without a branch works as before and says so", func(t *testing.T) {
		e := newSensorInventoryEnv(t)
		e.scan(e.tn, mainBranch, affected)
		out := e.scan(e.tn, nil, fixed)
		require.Equal(t, []string{fixed}, e.versions(e.tn))
		require.Zero(t, out.PackagesNotRecorded)
		require.NotEmpty(t, out.PackagesNote)
	})
}

// Two writers of a repository's first default never leave two defaults, and
// a report never overwrites the one set meanwhile.
func TestSetDefaultBranchIfNone(t *testing.T) {
	e := newSensorInventoryEnv(t)
	ctx := context.Background()
	_, err := e.pdb.ExecContext(context.Background(), `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`,
		shared.NewID().String(), e.tn.tenant.String(), e.tn.repo)
	require.NoError(t, err)
	repo := e.repoID(e.tn)
	_, err = e.pdb.ExecContext(context.Background(), `INSERT INTO asset_repositories (asset_id) VALUES ($1)`, repo.String())
	require.NoError(t, err)
	ids := make([]shared.ID, 6)
	for i := range ids {
		b, err := branch.NewBranch(repo, "b"+string(rune('0'+i)), branch.TypeOther)
		require.NoError(t, err)
		require.NoError(t, e.branches.Create(ctx, b))
		ids[i] = b.ID()
	}
	errs := make(chan error, len(ids))
	for i, id := range ids {
		go func() {
			if i == 0 {
				errs <- e.branches.SetDefaultBranch(ctx, repo, id, branch.DefaultSourceAdmin)
				return
			}
			_, err := e.branches.SetDefaultBranchIfNone(ctx, repo, id, branch.DefaultSourceInferred)
			errs <- err
		}()
	}
	for range ids {
		require.NoError(t, <-errs)
	}
	var n int
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT count(*) FROM repository_branches WHERE repository_id = $1 AND is_default`, repo.String()).Scan(&n))
	require.Equal(t, 1, n)
	name, source := e.defaultBranch(e.tn)
	require.Equal(t, "b0", name, "the administrator's choice wins whatever the order")
	require.Equal(t, branch.DefaultSourceAdmin, source)
	set, err := e.branches.SetDefaultBranchIfNone(ctx, repo, ids[1], branch.DefaultSourceInferred)
	require.NoError(t, err)
	require.False(t, set)
}
