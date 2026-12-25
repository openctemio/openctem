package automation

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// WithExecutorFindings sets the reader of the finding a message is about.
func WithExecutorFindings(r FindingReader) WorkflowExecutorOption {
	return func(e *WorkflowExecutor) { e.findings = r }
}

// checkMessageFindings refuses a message about a pentest finding, whoever
// runs the automation. What a campaign found leaves the platform only by the
// campaign's own ways, which check its TLP; ticket steps follow the same rule
// (ticketing.EgressGate). A finding that cannot be read is refused too.
func (e *WorkflowExecutor) checkMessageFindings(ctx context.Context, execCtx *ExecutionContext) error {
	ids, _ := stepSubjects(nil, execCtx.TriggerData)
	if len(ids) == 0 {
		return nil
	}
	if e.findings == nil {
		return errNotAuthorized(shared.ErrForbidden, "a message about a finding cannot be checked: finding reader not configured")
	}
	for _, id := range ids {
		f, err := e.findings.GetByID(ctx, execCtx.Run.TenantID, id)
		if errors.Is(err, shared.ErrNotFound) {
			return errSubjectNotFound
		}
		if err != nil {
			return fmt.Errorf("read the finding of the message: %w", err)
		}
		if ticketing.IsPentest(f) {
			return errNotAuthorized(shared.ErrForbidden, "pentest findings are not sent to a message channel by an automation")
		}
	}
	return nil
}
