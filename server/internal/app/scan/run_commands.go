package scan

// Storing a single scan's jobs (docs/architecture/job-dispatch.md, "Creating
// a run's jobs"): the step run and every command are written in one
// transaction, after all of them were built, so a failure leaves the run
// with no job at all (it then ends failed with the reason) instead of with
// part of them.

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// storeRunCommands stores a single scan's new step run (nil: the run has
// none) and its commands at once. The step run is written queued on the
// first command. In memory it is updated only once everything is stored.
func (s *Service) storeRunCommands(ctx context.Context, tenantID shared.ID, stepRun *scanrun.StepRun, cmds []*command.Command) error {
	var step *scanrun.StepRun
	if stepRun != nil {
		q := *stepRun
		if len(cmds) > 0 {
			q.CommandID = &cmds[0].ID
			q.Queue()
		}
		step = &q
	}
	if bc, ok := s.commandRepo.(command.BatchCreator); ok {
		if err := bc.CreateBatch(ctx, command.Batch{TenantID: tenantID, Commands: cmds, NewStepRun: step}); err != nil {
			return err
		}
	} else if err := s.storeRunCommandsOneByOne(ctx, step, cmds); err != nil {
		return err
	}
	if stepRun != nil {
		*stepRun = *step
	}
	return nil
}

// storeRunCommandsOneByOne is storeRunCommands for a command repository
// without transactions (in-memory repositories in tests): what was stored
// before a failure is canceled.
func (s *Service) storeRunCommandsOneByOne(ctx context.Context, step *scanrun.StepRun, cmds []*command.Command) error {
	created := make([]*command.Command, 0, len(cmds))
	for _, c := range cmds {
		if err := s.commandRepo.Create(ctx, c); err != nil {
			s.cancelCreated(ctx, created)
			return err
		}
		created = append(created, c)
	}
	// After the commands: the step run's command_id references them.
	if step != nil {
		return s.stepRunRepo.Create(ctx, step)
	}
	return nil
}

// cancelCreated cancels the commands already created when a later one
// fails (storeRunCommandsOneByOne only).
func (s *Service) cancelCreated(ctx context.Context, cmds []*command.Command) {
	for _, c := range cmds {
		c.Cancel()
		if err := s.commandRepo.Update(ctx, c); err != nil {
			s.logger.Warn("failed to cancel batch command", "command_id", c.ID.String(), "error", err)
		}
	}
}
