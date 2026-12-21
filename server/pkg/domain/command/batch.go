package command

// A trigger's commands are stored at once (docs/architecture/job-dispatch.md,
// "Creating a run's jobs"): one transaction holds every command of a single
// scan, or every chunk of one workflow step, with the step run they report
// to. A failure part-way leaves none of them, so a run never starts with half
// of its jobs, and nothing has to be canceled row by row.

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Batch is the commands of one trigger, stored together.
type Batch struct {
	// TenantID is the caller's tenant (from the principal). Every command
	// must carry it; the store writes it, never a command's own value.
	TenantID shared.ID
	// Commands are created in order.
	Commands []*Command
	// NewStepRun, when set, is created in the same transaction (a single
	// scan's one step), linked to its CommandID once the commands exist.
	// Its run must be the tenant's.
	NewStepRun *scanrun.StepRun
	// QueuedStepRun, when set, is written in the same transaction after
	// the commands: the step run as it is once linked to its first command
	// and queued. A step run that already finished is not reopened: the
	// batch then fails and nothing is stored.
	QueuedStepRun *scanrun.StepRun
}

// BatchCreator stores a Batch in one transaction: every row or none. The
// change notifier hears about the commands only after the commit.
type BatchCreator interface {
	CreateBatch(ctx context.Context, b Batch) error
}

// ErrBatchTenant refuses a batch with a command of another tenant, or
// without a tenant.
var ErrBatchTenant = errors.New("command batch: every command must belong to the caller's tenant")

// Validate checks what can be checked without the database: a tenant, and
// every command of that tenant.
func (b Batch) Validate() error {
	if b.TenantID.IsZero() {
		return ErrBatchTenant
	}
	for i, c := range b.Commands {
		if c == nil {
			return fmt.Errorf("command batch: command %d is nil", i)
		}
		if c.TenantID != b.TenantID {
			return fmt.Errorf("%w (command %d)", ErrBatchTenant, i)
		}
	}
	return nil
}

// StepRunIDs are the distinct step runs the batch's commands report to.
func (b Batch) StepRunIDs() []shared.ID {
	seen := make(map[shared.ID]bool)
	var out []shared.ID
	for _, c := range b.Commands {
		if c.StepRunID != nil && !seen[*c.StepRunID] {
			seen[*c.StepRunID] = true
			out = append(out, *c.StepRunID)
		}
	}
	return out
}
