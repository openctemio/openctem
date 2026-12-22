package cirun

import "github.com/openctemio/openctem/server/pkg/domain/cirun"

// JobVerdict is the verdict as the run's own job gets it; the job prints it
// into its log.
func JobVerdict(_ *cirun.Run, v *Verdict) *Verdict { return v }
