package server

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// triageProviders is where AI triage gets its models. A test puts its own there:
// no model on the test's own machine can be reached.
var triageProviders = func(f *llm.Factory) aitriage.ProviderFactory { return f }

// checkQuestions gives an AI check what AI triage knows: what would be sent for
// a finding, and where the organization's questions go.
type checkQuestions struct{ svc *aitriage.AITriageService }

func (q checkQuestions) Describe(ctx context.Context, tenant shared.ID, findings []shared.ID) ([]aicheck.Item, error) {
	return q.svc.DescribeForCheck(ctx, tenant, findings)
}

func (q checkQuestions) Place(ctx context.Context, tenant shared.ID) (aicheck.Place, error) {
	return q.svc.PlaceForCheck(ctx, tenant)
}

// Answers asks the connection the small question of a connection test.
func (q checkQuestions) Answers(ctx context.Context, tenant shared.ID) (aicheck.Tried, error) {
	return q.svc.AnswersForCheck(ctx, tenant)
}

// checkEvidence reads what may be said about a finding with evidence.
type checkEvidence struct {
	allowed interface {
		Allowed(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection, ceiling aipolicy.Class) (aievidence.Reason, error)
	}
	evidence  tenantai.EvidenceSource
	parameter interface {
		WeakParameter(ctx context.Context, tenant, finding shared.ID) (parameter string, unclear bool, err error)
	}
}

// ForQuestion implements aitriage.EvidenceReader.
func (r checkEvidence) ForQuestion(ctx context.Context, f *vulnerability.Finding, conn tenant.AIConnection, ceiling aipolicy.Class, hosts []string) (aitriage.QuestionEvidence, error) {
	e, err := r.evidence.ForFinding(ctx, f, conn, ceiling, hosts)
	if err != nil {
		return aitriage.QuestionEvidence{}, err
	}
	out := aitriage.QuestionEvidence{Notes: e.Notes(ceiling), Suspicious: e.Suspicious, GroupKey: e.GroupKey,
		Enough:   func(code bool) (bool, []aipolicy.Field) { return e.FalsePositivePossible(f, code) },
		Recorded: func(ctx context.Context) (int, error) { return r.evidence.CountRecorded(ctx, f) }}
	out.Missing = make(map[aipolicy.Field]string, len(e.Missing))
	for _, m := range e.Missing {
		out.Missing[m.Field] = string(m.Reason)
	}
	for _, p := range e.Parts {
		out.Texts = append(out.Texts, aiquestion.Text{Field: p.Field, Text: p.Text, Cut: p.Cut})
	}
	out.Parameter, out.Unclear, err = r.parameter.WeakParameter(ctx, f.TenantID(), f.ID())
	return out, err
}

// Sends implements aitriage.EvidenceReader.
func (r checkEvidence) Sends(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection, ceiling aipolicy.Class) (bool, error) {
	why, err := r.allowed.Allowed(ctx, tenantID, conn, ceiling)
	return err == nil && why == "", err
}

func aiCheckHandler(svc *Services, findings *handler.VulnerabilityHandler, log *logger.Logger) *handler.AICheckHandler {
	h := handler.NewAICheckHandler(svc.AICheckPeople, svc.AICheckResults, svc.DataScope, log)
	h.SetAuditService(svc.Audit)
	h.SetFindings(findings)
	return h
}
