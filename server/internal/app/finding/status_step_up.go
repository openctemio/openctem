package finding

import (
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// StatusStepUp says whether a change of n findings to a status asks for a
// recent sign-in, and which of the organization's rules decides how recent.
// A move between open statuses never asks. Closing one finding is a routine
// action, closing several a sensitive one. The routes gate with it, and so
// must every other way to a person's change of status.
func StatusStepUp(to vulnerability.FindingStatus, n int) (tier stepup.Tier, needed bool) {
	switch {
	case !to.IsClosed():
		return "", false
	case n == 1:
		return stepup.TierRoutine, true
	default:
		return stepup.TierSensitive, true
	}
}
