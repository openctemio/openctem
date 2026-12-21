package scanrun

// Storing a workflow step's jobs (docs/architecture/job-dispatch.md,
// "Creating a run's jobs"): every chunk's command and the step's queued
// state are written in one transaction, after all commands were built, so a
// failure leaves the step with no job (it then fails with the reason)
// instead of with part of them.

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// storeStepCommands stores a step's commands at once; with queue, the step
// run is written in the same transaction, linked to the first command and
// queued. In memory the step run changes only once everything is stored.
func (s *Service) storeStepCommands(ctx context.Context, tenantID shared.ID, stepRun *scanrun.StepRun, cmds []*command.Command, queue bool) error {
	if len(cmds) == 0 {
		return nil
	}
	var queued *scanrun.StepRun
	if queue {
		q := *stepRun
		q.CommandID = &cmds[0].ID
		q.Queue()
		queued = &q
	}
	if bc, ok := s.commandRepo.(command.BatchCreator); ok {
		if err := bc.CreateBatch(ctx, command.Batch{TenantID: tenantID, Commands: cmds, QueuedStepRun: queued}); err != nil {
			return err
		}
	} else if err := s.storeStepCommandsOneByOne(ctx, queued, cmds); err != nil {
		return err
	}
	if queued != nil {
		*stepRun = *queued
	}
	return nil
}

// storeStepCommandsOneByOne is storeStepCommands for a command repository
// without transactions (in-memory repositories in tests): what was stored
// before a failure is canceled.
func (s *Service) storeStepCommandsOneByOne(ctx context.Context, queued *scanrun.StepRun, cmds []*command.Command) error {
	created := make([]*command.Command, 0, len(cmds))
	for _, c := range cmds {
		if err := s.commandRepo.Create(ctx, c); err != nil {
			s.cancelStepCommands(ctx, created)
			return err
		}
		created = append(created, c)
	}
	if queued != nil {
		return s.stepRunRepo.Update(ctx, queued)
	}
	return nil
}

// cancelStepCommands cancels the commands of a step already created when a
// later one cannot be (storeStepCommandsOneByOne only).
func (s *Service) cancelStepCommands(ctx context.Context, cmds []*command.Command) {
	for _, c := range cmds {
		c.Cancel()
		if err := s.commandRepo.Update(ctx, c); err != nil {
			s.logger.Warn("failed to cancel step command", "command_id", c.ID.String(), "error", err)
		}
	}
}
