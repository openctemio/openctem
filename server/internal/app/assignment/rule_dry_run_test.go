package assignment

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type dryRunRules struct {
	accesscontrol.Repository
	rule *accesscontrol.AssignmentRule
}

func (r dryRunRules) GetAssignmentRule(context.Context, shared.ID, shared.ID) (*accesscontrol.AssignmentRule, error) {
	return r.rule, nil
}

// dryRunScopes is never asked: an owner sees everything.
type dryRunScopes struct{ datascope.Repository }

// dryRunFindings holds n findings, the newest first; those from firstMatch on
// are critical.
type dryRunFindings struct {
	ids        []shared.ID
	at         map[shared.ID]int
	firstMatch int
	read       func(ctx context.Context, batch int) error // before each batch
	batches    int
	listErr    error
}

func newDryRunFindings(n, firstMatch int) *dryRunFindings {
	f := &dryRunFindings{at: map[shared.ID]int{}, firstMatch: firstMatch}
	for i := range n {
		id := shared.NewID()
		f.ids, f.at[id] = append(f.ids, id), i
	}
	return f
}

func (f *dryRunFindings) NewestIDs(_ context.Context, _ vulnerability.FindingFilter, limit int) ([]shared.ID, error) {
	return f.ids[:min(limit, len(f.ids))], f.listErr
}

func (f *dryRunFindings) Count(context.Context, vulnerability.FindingFilter) (int64, error) {
	return int64(len(f.ids)), nil
}

func (f *dryRunFindings) RuleFacts(ctx context.Context, _ shared.ID, ids []shared.ID) ([]vulnerability.RuleFacts, error) {
	f.batches++
	if f.read != nil {
		if err := f.read(ctx, f.batches); err != nil {
			return nil, err
		}
	}
	out := make([]vulnerability.RuleFacts, 0, len(ids))
	for _, id := range ids {
		sev := "low"
		if f.at[id] >= f.firstMatch {
			sev = "critical"
		}
		out = append(out, vulnerability.RuleFacts{ID: id, Severity: sev, Source: "sca"})
	}
	return out, nil
}

func dryRunService(findings *dryRunFindings, user string) (*RuleService, func(context.Context) (*TestRuleResult, error)) {
	tenant := shared.NewID()
	rule := accesscontrol.ReconstituteAssignmentRule(shared.NewID(), tenant, "Critical", "", 1, true,
		accesscontrol.AssignmentConditions{FindingSeverity: []string{"critical"}}, shared.NewID(),
		accesscontrol.AssignmentOptions{}, time.Now(), time.Now(), nil)
	svc := NewRuleService(dryRunRules{rule: rule}, nil, logger.NewNop())
	svc.SetFindingRepository(findings)
	svc.SetDataScope(datascope.New(dryRunScopes{}, func(context.Context) datascope.Caller {
		return datascope.Caller{UserID: user, IsOwner: true}
	}, logger.NewNop()))
	return svc, func(ctx context.Context) (*TestRuleResult, error) {
		return svc.TestRule(ctx, tenant.String(), rule.ID().String())
	}
}

func wantDryRun(t *testing.T, res *TestRuleResult, matching, examined, total int64, complete bool) {
	t.Helper()
	if res.MatchingFindings != matching || res.Examined != examined || res.Total != total || res.Complete != complete {
		t.Fatalf("%d of %d (total %d, complete %v), want %d of %d (total %d, complete %v)",
			res.MatchingFindings, res.Examined, res.Total, res.Complete, matching, examined, total, complete)
	}
}

// Matches behind the newest 500 findings are counted, and the answer says how
// many findings were looked at.
func TestTestRule_LooksAtEveryFinding(t *testing.T) {
	_, run := dryRunService(newDryRunFindings(2_536, 2_500), "")
	res, err := run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantDryRun(t, res, 36, 2_536, 2_536, true)
	if len(res.SampleFindings) != 5 {
		t.Errorf("%d samples, want 5", len(res.SampleFindings))
	}
}

func TestTestRule_StopsAtTheLimitAndSaysSo(t *testing.T) {
	findings := newDryRunFindings(120, 90)
	svc, run := dryRunService(findings, "")
	svc.testLimits = testLimits{findings: 100, batch: 30, time: time.Minute}
	res, err := run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantDryRun(t, res, 10, 100, 120, false)
	if findings.batches != 4 {
		t.Errorf("%d batches, want 4", findings.batches)
	}
}

// Out of time: what was counted so far, marked as incomplete; with nothing
// looked at there is no count to give.
func TestTestRule_StopsAtTheTimeLimit(t *testing.T) {
	for name, slowBatch := range map[string]int{"after two batches": 3, "before the first": 1} {
		t.Run(name, func(t *testing.T) {
			findings := newDryRunFindings(100, 0)
			findings.read = func(ctx context.Context, batch int) error {
				if batch < slowBatch {
					return nil
				}
				<-ctx.Done()
				return errors.New("canceling statement due to user request")
			}
			svc, run := dryRunService(findings, "")
			svc.testLimits = testLimits{findings: 100, batch: 10, time: 50 * time.Millisecond}
			res, err := run(t.Context())
			if slowBatch == 1 {
				if !errors.Is(err, shared.ErrQueryTimeout) {
					t.Fatalf("answered %+v, %v; want a time-out", res, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantDryRun(t, res, 20, 20, 100, false)
		})
	}
}

// A read that fails is an error at every point, never "no match" or a part
// that reads like the whole.
func TestTestRule_FailedReadIsAnError(t *testing.T) {
	broken := errors.New("connection lost")
	list := newDryRunFindings(10, 0)
	list.listErr = broken
	later := newDryRunFindings(2_500, 0)
	later.read = func(_ context.Context, batch int) error {
		if batch == 2 {
			return broken
		}
		return nil
	}
	for name, f := range map[string]*dryRunFindings{"list": list, "second batch": later} {
		_, run := dryRunService(f, "")
		if res, err := run(t.Context()); !errors.Is(err, broken) || res != nil {
			t.Errorf("%s: answered %+v, %v", name, res, err)
		}
	}
}

// One person runs one test at a time; afterwards the next one is taken again.
func TestTestRule_OneAtATimePerPerson(t *testing.T) {
	findings := newDryRunFindings(10, 0)
	started, finish := make(chan struct{}), make(chan struct{})
	findings.read = func(_ context.Context, batch int) error {
		if batch == 1 {
			close(started)
			<-finish
		}
		return nil
	}
	_, run := dryRunService(findings, shared.NewID().String())
	first := make(chan error, 1)
	go func() { _, err := run(context.Background()); first <- err }()
	<-started
	if _, err := run(t.Context()); !errors.Is(err, shared.ErrConflict) {
		t.Errorf("second test beside the first: %v, want a conflict", err)
	}
	close(finish)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if _, err := run(t.Context()); err != nil {
		t.Errorf("test after the first ended: %v", err)
	}
}
