package tenablesc

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/contract/outcome"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// A purge or recycle rotation removes the previous batch's data from the
// customer's Tenable.sc: only once every result of that batch is stored.

type memAudit struct {
	audit.Repository
	mu   sync.Mutex
	logs []*audit.AuditLog
}

func (m *memAudit) Create(_ context.Context, l *audit.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = append(m.logs, l)
	return nil
}

func (m *memAudit) ChainsInDatabase() bool { return true }

func (m *memAudit) changes(change string) []*audit.AuditLog {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*audit.AuditLog
	for _, l := range m.logs {
		if l.Metadata()["change"] == change {
			out = append(out, l)
		}
	}
	return out
}

// completeBatch completes cmd with the given result metadata and reports,
// then reads the coverage status (which settles it).
func completeBatch(t *testing.T, e *env, cmd *command.Command, md map[string]any, reports ...ingestreport.CoverageReport) {
	t.Helper()
	base := map[string]any{"licensed_ips": 100, "active_ips_before": 40, "active_ips": 42, "coverage": "full"}
	for k, v := range md {
		base[k] = v
	}
	cmd.Status = command.CommandStatusCompleted
	cmd.Result, _ = json.Marshal(map[string]any{
		"target_outcomes": []outcome.Target{{Target: "192.0.2.1", State: outcome.Done}, {Target: "192.0.2.2", State: outcome.Done}},
		"metadata":        base,
	})
	e.reports.reports[cmd.ID] = reports
	if _, err := e.svc.CoverageStatus(context.Background(), e.intg); err != nil {
		t.Fatal(err)
	}
}

func savedReport(accepted int, extra ...ingestreport.SegmentOutcome) ingestreport.CoverageReport {
	outs := map[string]ingestreport.SegmentOutcome{"0": {AcceptedAssets: accepted, AcceptedFindings: 3}}
	for i, o := range extra {
		outs[string(rune('1'+i))] = o
	}
	return ingestreport.CoverageReport{State: protov2.StateCompleted, ToolName: ToolName, SegmentOutcomes: outs}
}

func TestRotation_NeverArmsRemovalWhenResultsAreNotStored(t *testing.T) {
	two := map[string]any{"hosts": 2, "open": 3, "reports": 1}
	cases := map[string]struct {
		md      map[string]any
		reports []ingestreport.CoverageReport
	}{
		"failed report":  {two, []ingestreport.CoverageReport{{State: protov2.StateFailed, ToolName: ToolName}}},
		"expired report": {two, []ingestreport.CoverageReport{{State: protov2.StateExpired, ToolName: ToolName}}},
		"another tool":   {two, []ingestreport.CoverageReport{{State: protov2.StateCompleted, ToolName: "nessus"}}},
		"no report":      {two, nil},
		"missing report": {map[string]any{"hosts": 2, "open": 3, "reports": 2}, []ingestreport.CoverageReport{savedReport(2)}},
		"fewer hosts":    {two, []ingestreport.CoverageReport{savedReport(1)}},
		"refused results": {two, []ingestreport.CoverageReport{savedReport(2, ingestreport.SegmentOutcome{RejectedFindings: 1,
			Errors: []protov2.ItemError{{Pointer: "/findings/0", Code: protov2.CodeFindingNotStored}}})}},
		"held results": {two, []ingestreport.CoverageReport{savedReport(2, ingestreport.SegmentOutcome{QuarantinedAssets: 1})}},
	}
	for _, mode := range []string{"purge", "recycle"} {
		for name, c := range cases {
			t.Run(mode+" "+name, func(t *testing.T) {
				e, l := rotationEnv(t, mode)
				cmd, _ := dispatchBatch(t, e, 2, "192.0.2.1", "192.0.2.2")
				completeBatch(t, e, cmd, c.md, c.reports...)
				s := State(e.intg)
				if s.PurgeFrom != "" || s.RecycleNext {
					t.Fatalf("removal armed for a batch whose results are not stored: %+v", s)
				}
				if !strings.HasPrefix(s.RotationStalled, "Paused: the last batch was not fully saved") {
					t.Fatalf("pause reason = %q", s.RotationStalled)
				}
				if strings.Contains(s.RotationStalled, "192.0.2.") {
					t.Fatalf("pause reason names an address: %q", s.RotationStalled)
				}
				if got := l.settled[len(l.settled)-1]; len(got.Done) != 0 || len(got.Unfinished) != 2 {
					t.Fatalf("targets of an unsaved batch counted as assessed: %+v", got)
				}
				if st, _ := e.svc.CoverageStatus(context.Background(), e.intg); st.Ready {
					t.Fatal("a paused rotation went on by itself")
				}
				// The next batch (after a resume) never names the unsaved one.
				if _, err := e.svc.ResumeRotation(context.Background(), e.tenant, e.intg.ID(), nil); err != nil {
					t.Fatal(err)
				}
				s = State(e.intg)
				if s.PurgeFrom != "" || s.RecycleNext != (mode == "recycle") {
					t.Fatalf("resumed %s state %+v", mode, s)
				}
			})
		}
	}
}

func TestRotation_StoredResultsArmRemovalWithoutFalsePause(t *testing.T) {
	excluded := ingestreport.SegmentOutcome{RejectedFindings: 1, Errors: []protov2.ItemError{
		{Pointer: "/assets/4", Code: protov2.CodeAssetExcluded},
		{Pointer: "/findings/7/asset_ref", Code: protov2.CodeAssetExcluded},
	}}
	cases := map[string]struct {
		md      map[string]any
		reports []ingestreport.CoverageReport
	}{
		"all saved":            {map[string]any{"hosts": 2, "open": 3, "reports": 1}, []ingestreport.CoverageReport{savedReport(3)}},
		"two reports":          {map[string]any{"hosts": 2, "open": 3, "reports": 2}, []ingestreport.CoverageReport{savedReport(1), savedReport(1)}},
		"scope exclusion":      {map[string]any{"hosts": 2, "open": 3, "reports": 1}, []ingestreport.CoverageReport{savedReport(1, excluded)}},
		"nothing found":        {map[string]any{"hosts": 0, "open": 0, "reports": 0}, nil},
		"older sensor no keys": {nil, []ingestreport.CoverageReport{{State: protov2.StateCompleted, ToolName: ToolName}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e, l := rotationEnv(t, "purge")
			cmd, _ := dispatchBatch(t, e, 2, "192.0.2.1", "192.0.2.2")
			completeBatch(t, e, cmd, c.md, c.reports...)
			s := State(e.intg)
			if s.RotationStalled != "" || s.PurgeFrom != cmd.ID.String() {
				t.Fatalf("stored batch: %+v", s)
			}
			if got := l.settled[len(l.settled)-1]; len(got.Done) != 2 {
				t.Fatalf("settlement %+v", got)
			}
		})
	}
}

func TestRotation_OffModeDoesNotCountUnsavedTargetsAsAssessed(t *testing.T) {
	e, l := rotationEnv(t, "off")
	cmd, _ := dispatchBatch(t, e, 2, "192.0.2.1", "192.0.2.2")
	completeBatch(t, e, cmd, map[string]any{"hosts": 2, "reports": 1},
		ingestreport.CoverageReport{State: protov2.StateFailed, ToolName: ToolName})
	if s := State(e.intg); s.RotationStalled != "" {
		t.Fatalf("rotation off never pauses: %+v", s)
	}
	if got := l.settled[0]; len(got.Done) != 0 || len(got.Unfinished) != 2 {
		t.Fatalf("settlement %+v", got)
	}
}

func TestRotation_RemovalIsAuditedWithoutAddresses(t *testing.T) {
	e, _ := rotationEnv(t, "purge")
	repo := &memAudit{}
	e.svc.audit = auditapp.NewAuditService(repo, logger.NewNop())
	cmd1, _ := dispatchBatch(t, e, 2, "192.0.2.1", "192.0.2.2")
	completeBatch(t, e, cmd1, map[string]any{"rotation_repository_id": "17", "rotation_repository_name": "openctem-rotation"})
	cmd2, p2 := dispatchBatch(t, e, 2, "198.51.100.1")
	if p2.Purge == nil {
		t.Fatal("the second batch purges the first")
	}
	completeBatch(t, e, cmd2, map[string]any{"purged_addresses": 2, "purged_repository_name": "openctem-rotation",
		"purged_repository_id": "17", "rotation_repository_id": "17"})
	logs := repo.changes("coverage_rotation_removed")
	if len(logs) != 1 {
		t.Fatalf("removal audit entries = %d", len(logs))
	}
	md := logs[0].Metadata()
	if md["repository"] != "openctem-rotation" || md["batch_id"] != cmd2.ID.String() || md["previous_batch_id"] != cmd1.ID.String() {
		t.Fatalf("audit metadata %+v", md)
	}
	if n, _, _ := intValue(md["addresses"]); n != 2 {
		t.Fatalf("addresses = %v", md["addresses"])
	}
	if strings.Contains(logs[0].Message(), "192.0.2.") || logs[0].TenantID() == nil || *logs[0].TenantID() != e.tenant {
		t.Fatalf("audit entry %q tenant %v", logs[0].Message(), logs[0].TenantID())
	}
	if got := State(e.intg).RotationRepositoryIDs; len(got) != 1 || got[0] != "17" {
		t.Fatalf("rotation repositories %v", got)
	}
}

func TestRotationRepositories_TenantScopedAndFailClosed(t *testing.T) {
	ctx := context.Background()
	e, _ := rotationEnv(t, "purge")
	cmd, _ := dispatchBatch(t, e, 2, "192.0.2.1")

	// Rotating, repositories not known yet: active with none named.
	active, repos, err := e.svc.RotationRepositories(ctx, e.tenant, cmd.ID)
	if err != nil || !active || len(repos) != 0 {
		t.Fatalf("before any result: %v %v %v", active, repos, err)
	}
	completeBatch(t, e, cmd, map[string]any{"rotation_repository_id": "17"})
	if active, repos, _ = e.svc.RotationRepositories(ctx, e.tenant, cmd.ID); !active || !repos["17"] {
		t.Fatalf("after a result: %v %v", active, repos)
	}
	// Another tenant's command id names nothing.
	if active, repos, _ = e.svc.RotationRepositories(ctx, shared.NewID(), cmd.ID); active || len(repos) != 0 {
		t.Fatalf("another tenant: %v %v", active, repos)
	}
	// A connector without rotation rotates nothing.
	off, _ := rotationEnv(t, "off")
	c2, _ := dispatchBatch(t, off, 2, "192.0.2.1")
	if active, _, _ = off.svc.RotationRepositories(ctx, off.tenant, c2.ID); active {
		t.Fatal("rotation off reported as rotating")
	}
}

func TestRotation_RemovalBeforeAFailureIsAudited(t *testing.T) {
	e, _ := rotationEnv(t, "purge")
	repo := &memAudit{}
	e.svc.audit = auditapp.NewAuditService(repo, logger.NewNop())
	cmd1, _ := dispatchBatch(t, e, 2, "192.0.2.1", "192.0.2.2")
	completeBatch(t, e, cmd1, nil)
	cmd2, _ := dispatchBatch(t, e, 2, "198.51.100.1")
	//nolint:misspell // the connector's published error code
	failBatch(t, e, cmd2, `tenable.sc scan on "sc-prod": LICENCE_CAPACITY: the Tenable.sc licence capacity the batch needs is not free yet `+
		`(after purging 2 address(es) of the previous batch from "openctem-rotation")`)
	logs := repo.changes("coverage_rotation_removed")
	if len(logs) != 1 || logs[0].Metadata()["repository"] != "openctem-rotation" {
		t.Fatalf("audit entries %d", len(logs))
	}
	if s := State(e.intg); s.RotationStalled != "" || s.PurgeFrom != "" {
		t.Fatalf("a capacity refusal after a purge waits, never pauses or purges again: %+v", s)
	}
}

// Aging scans into the coverage repository, whose data Tenable.sc ages out:
// it counts as a rotation repository (a "fixed" row from it closes nothing,
// and an address there is the same machine as in the organization's own).
func TestRotationRepositories_AgingNamesTheCoverageRepository(t *testing.T) {
	ctx := context.Background()
	e, _ := rotationEnv(t, "aging")
	cmd, _ := dispatchBatch(t, e, 2, "192.0.2.1")
	active, repos, err := e.svc.RotationRepositories(ctx, e.tenant, cmd.ID)
	if err != nil || !active || !repos["5"] || len(repos) != 1 {
		t.Fatalf("aging: %v %v %v", active, repos, err)
	}
}
