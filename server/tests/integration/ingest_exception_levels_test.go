package integration

// At import an exception closes a new finding only when it was approved by as
// many people as that finding needs under the organization's level in force.
// A finding it closes in that import sends no created event (notices,
// tickets, automations and AI triage start from it), announces no priority
// and gets no due date; the numbers on the result stay as they were.

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// quietRecorder classifies nothing and records which findings it was told to
// announce.
type quietRecorder struct{ announced []string }

func (q *quietRecorder) EnrichAndClassifyBatch(context.Context, shared.ID, []*vulnerability.Finding, map[shared.ID]*asset.Asset) error {
	return nil
}

func (q *quietRecorder) EnrichAndClassifyQuietly(_ context.Context, _ shared.ID, fs []*vulnerability.Finding, _ map[shared.ID]*asset.Asset) (func(context.Context, func(*vulnerability.Finding) bool), error) {
	return func(_ context.Context, keep func(*vulnerability.Finding) bool) {
		for _, f := range fs {
			if keep(f) {
				q.announced = append(q.announced, f.RuleID())
			}
		}
	}, nil
}

type exceptionRig struct {
	*v2Rig
	created  []string
	sla      *slaRecorder
	classify *quietRecorder
}

func newExceptionRig(t *testing.T) *exceptionRig {
	er := &exceptionRig{sla: &slaRecorder{}, classify: &quietRecorder{}}
	er.v2Rig = newV2RigWith(t, ingest.DefaultBlindingGuard(), func(svc *ingest.Service, db *postgres.DB) {
		log := logger.NewNop()
		repo := postgres.NewSuppressionRepository(db)
		rules := suppression.NewService(repo, log)
		vuln := finding.NewVulnerabilityService(postgres.NewVulnerabilityRepository(db), postgres.NewFindingRepository(db), log)
		vuln.SetSoloApproval(nil, nil, tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))))
		rules.SetApprovalPolicy(finding.NewRulePolicyEvaluator(vuln, repo))
		svc.SetSuppressionChecker(rules)
		svc.SetPriorityClassifier(er.classify)
		svc.SetSLAApplier(er.sla)
		svc.SetFindingCreatedCallback(func(_ context.Context, _ shared.ID, fs []*vulnerability.Finding) {
			for _, f := range fs {
				er.created = append(er.created, f.RuleID())
			}
		})
	})
	return er
}

func (r *exceptionRig) level(tenant shared.ID, level string) {
	r.t.Helper()
	if _, err := r.db.ExecContext(context.Background(), `UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{finding_approvals}',
		COALESCE(settings->'finding_approvals', '{}'::jsonb) || jsonb_build_object('fp_approval', $2::text, 'accept_approval', $2::text)) WHERE id = $1`,
		tenant.String(), level); err != nil {
		r.t.Fatal(err)
	}
}

func (r *exceptionRig) rule(tenant shared.ID, ruleID, tier string) {
	r.t.Helper()
	if _, err := r.db.ExecContext(context.Background(), `INSERT INTO suppression_rules (id, tenant_id, name, rule_id, suppression_type, status, approved_at, tier)
		VALUES ($1, $2, 'fp', $3, 'false_positive', 'approved', NOW(), $4)`, shared.NewID().String(), tenant.String(), ruleID, tier); err != nil {
		r.t.Fatal(err)
	}
}

func (r *exceptionRig) send(tn v2Tenant, severity map[string]string) *ingest.Output {
	r.t.Helper()
	tid := tn.tenant
	agt := &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
	rep := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "semgrep"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
		Assets:   []ctis.Asset{{ID: "a", Type: ctis.AssetTypeRepository, Value: "github.com/acme/exc-" + tn.tenant.String()[:8]}}}
	names := make([]string, 0, len(severity))
	for rule := range severity {
		names = append(names, rule)
	}
	slices.Sort(names)
	for i, rule := range names {
		rep.Findings = append(rep.Findings, ctis.Finding{AssetRef: "a", Type: ctis.FindingTypeVulnerability, Title: rule, RuleID: rule,
			Severity: ctis.Severity(severity[rule]), Location: &ctis.FindingLocation{Path: "app/run.py", StartLine: 3 + i, Snippet: rule + "()"}})
	}
	out, err := r.svc.Ingest(context.Background(), agt, ingest.Input{Report: rep})
	if err != nil || len(out.Errors) > 0 {
		r.t.Fatalf("ingest: %v %+v", err, out)
	}
	return out
}

func (r *exceptionRig) status(tenant shared.ID, rule string) string {
	r.t.Helper()
	var s string
	if err := r.db.QueryRowContext(context.Background(), `SELECT status FROM findings WHERE tenant_id = $1 AND rule_id = $2`, tenant.String(), rule).Scan(&s); err != nil {
		r.t.Fatal(err)
	}
	return s
}

func TestIngest_ExceptionFollowsTheLevelInForce(t *testing.T) {
	r := newExceptionRig(t)
	tn, other := r.newTenant(), r.newTenant()
	r.level(other.tenant, "off")
	r.rule(other.tenant, "py.a", "single")
	r.level(tn.tenant, "off")
	r.rule(tn.tenant, "py.a", "single")
	r.rule(tn.tenant, "py.b", "single")

	// Off: one person's exception closes a critical finding, as before.
	r.send(tn, map[string]string{"py.a": "critical"})
	if st := r.status(tn.tenant, "py.a"); st != "false_positive" {
		t.Fatalf("level off: %s", st)
	}
	// Serious only: the same exception no longer closes a new critical one;
	// the closed one stays closed when it is seen again.
	r.level(tn.tenant, "high_and_above")
	r.send(tn, map[string]string{"py.a": "critical", "py.b": "critical"})
	if a, b := r.status(tn.tenant, "py.a"), r.status(tn.tenant, "py.b"); a != "false_positive" || b == "false_positive" {
		t.Fatalf("serious only: seen again %s, new %s", a, b)
	}
	// The other organization keeps its own level.
	r.send(other, map[string]string{"py.a": "critical"})
	if st := r.status(other.tenant, "py.a"); st != "false_positive" {
		t.Fatalf("another organization's level applied: %s", st)
	}
}

func TestIngest_ExceptionClosesQuietly(t *testing.T) {
	r := newExceptionRig(t)
	tn := r.newTenant()
	r.level(tn.tenant, "all")
	r.rule(tn.tenant, "py.enough", "security")
	r.rule(tn.tenant, "py.short", "peer")
	out := r.send(tn, map[string]string{"py.enough": "critical", "py.short": "critical", "py.none": "low"})
	want := []string{"py.none", "py.short"}
	for name, got := range map[string][]string{"created events": r.created, "announced priorities": r.classify.announced, "due dates": r.sla.rules} {
		got = slices.Clone(got)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s for %v, want %v", name, got, want)
		}
	}
	if out.FindingsCreated != 3 || out.FindingsSuppressed != 1 || out.FindingsUpdated != 0 || out.FindingsSkipped != 0 {
		t.Fatalf("numbers: created %d closed by a rule %d updated %d skipped %d", out.FindingsCreated, out.FindingsSuppressed, out.FindingsUpdated, out.FindingsSkipped)
	}
}

// TestIngest_ExceptionLevels_Timing prints the time of an import of 10,000
// findings with 0 and with 200 active exceptions (EXCEPTION_TIMING=1). It runs
// on two builds in turns; the comparison is made outside. Without the variable
// it runs once at a small size and checks only that every finding is stored.
func TestIngest_ExceptionLevels_Timing(t *testing.T) {
	findings, exceptions := 200, 20
	if os.Getenv("EXCEPTION_TIMING") == "1" {
		findings, exceptions = 10_000, 200
	}
	r := newExceptionRig(t)
	for _, rules := range []int{0, exceptions} {
		tn := r.newTenant()
		r.level(tn.tenant, "all")
		for i := range rules {
			r.rule(tn.tenant, fmt.Sprintf("py.rule%d", i), "peer")
		}
		sev := make(map[string]string, findings)
		for i := range findings {
			sev[fmt.Sprintf("py.rule%d", i)] = "low"
		}
		start := time.Now()
		out := r.send(tn, sev)
		t.Logf("rules=%d created=%d closed=%d ms=%d", rules, out.FindingsCreated, out.FindingsSuppressed, time.Since(start).Milliseconds())
		if out.FindingsCreated != findings {
			t.Errorf("with %d exceptions %d of %d findings are stored", rules, out.FindingsCreated, findings)
		}
	}
}
