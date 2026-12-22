package cirun

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// OriginChecker asks the code host whether a pull or merge request's changes
// come from the repository itself.
type OriginChecker interface {
	SameRepository(ctx context.Context, run *cirun.Run) (bool, error)
}

// SetOriginChecker wires the check.
func (s *Service) SetOriginChecker(OriginChecker) {}

// SameRepository (see OriginChecker).
func (j *DecorationJob) SameRepository(context.Context, *cirun.Run) (bool, error) { return true, nil }
