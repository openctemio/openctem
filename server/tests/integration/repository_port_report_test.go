package integration

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A repository on a code host with its own port, reported by a sensor or in
// an imported file: the report names no port, and its finding lands on the
// stored repository.
func TestRepositoryPort_ReportOutsideCI(t *testing.T) {
	const address = "https://git.example.com:8443/acme/api"
	for _, name := range []string{"a sensor's task", "a sensor without a task", "an imported file"} {
		t.Run(name, func(t *testing.T) {
			rr := newRepoRun(t)
			ctx, tid := context.Background(), rr.tn.tenant
			db := &postgres.DB{DB: rr.r.db}
			svc := assetapp.NewAssetService(postgres.NewAssetRepository(db), logger.NewNop())
			svc.SetRepositoryExtensionRepository(postgres.NewRepositoryExtensionRepository(db))
			svc.SetBranchRepository(postgres.NewBranchRepository(db))
			svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(db))
			a, _, err := svc.CreateRepositoryAsset(ctx, assetapp.CreateRepositoryAssetInput{TenantID: tid.String(), Name: "api", FullName: "acme/api",
				WebURL: address, CloneURL: address + ".git", Criticality: "medium", DefaultBranch: "main"})
			if err != nil {
				t.Fatal(err)
			}
			id := a.ID().String()
			agt := &sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive}
			var opts ingest.Options
			if name != "an imported file" {
				agt.ID, agt.Type = rr.tn.sensor, sensor.SensorTypeCollector // a worker may not report without a task
			}
			if name == "a sensor's task" {
				agt.Type = sensor.SensorTypeWorker
				cmd := rr.r.runCommand(rr.tn, "semgrep", "", "completed", 0)
				opts.Binding = ingest.Binding{Kind: ingest.BindingCommand, CommandID: &cmd, Targets: []string{address + ".git"}, Tool: "semgrep"}
			}
			rep := ciReport("git.example.com/acme/api", ciFinding("Weak hash", "go.weak-hash", "medium", ctis.FindingTypeVulnerability, "hash.go", 10))
			_, ingestErr := rr.r.svc.Ingest(ctx, agt, ingest.Input{Report: &rep, Options: opts})
			var on string
			var stored int
			if err := db.QueryRowContext(ctx, `SELECT COALESCE((SELECT string_agg(f.asset_id::text, ' ') FROM findings f WHERE f.tenant_id = $1), ''),
				(SELECT count(*) FROM assets a WHERE a.tenant_id = $1 AND a.asset_type = 'repository' AND a.name LIKE 'git.example.com%')`, tid.String()).Scan(&on, &stored); err != nil {
				t.Fatal(err)
			}
			if ingestErr != nil || on != id || stored != 1 {
				t.Errorf("ingest %v; the finding is on %q, want %q; %d repositories, want 1", ingestErr, on, id, stored)
			}
		})
	}
}
