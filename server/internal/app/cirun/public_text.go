package cirun

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// Everybody can read a public repository's pull requests, checks and job
// logs, so a verdict shown there gives details only of the problems the pull
// request adds. Every other problem is a count and a link
// (docs/architecture/ci-runner-identity.md, "Public repositories").

// publicRepository reports whether strangers may read the repository, from
// the most recent answer: the code host's now, else the job's signed token.
// Anything that does not say private or internal is public.
func publicRepository(now, token string) bool {
	v := cirun.CleanVisibility(now)
	if v == "" {
		v = cirun.CleanVisibility(token)
	}
	return v != cirun.VisibilityPrivate && v != cirun.VisibilityInternal
}

// withheldMessage replaces the text of a reason whose details are withheld.
const withheldMessage = "details are in the console: this repository is public"

// JobVerdict is the verdict as the run's own job gets it; the job prints it
// into its log. The decision, the reasons' codes and the counts are those of
// the stored verdict, so a job's exit code never depends on the visibility.
func JobVerdict(run *cirun.Run, v *Verdict) *Verdict {
	if run == nil || v == nil || !publicRepository("", run.Visibility) {
		return v
	}
	return publicVerdict(run, v)
}

// publicVerdict is a copy of v fit for strangers: each reason about a finding
// the pull request did not add keeps only its code and mode, a secret the
// pull request adds is named by its kind, and an exception loses its reason.
func publicVerdict(run *cirun.Run, v *Verdict) *Verdict {
	out := *v
	out.Reasons = make([]cirun.GateReason, len(v.Reasons))
	out.withheld = make([]bool, len(v.Reasons))
	// Only a pull request adds problems, and only a comparison with its
	// target branch tells which.
	comparable := (run.PullRequest != "" || gitlabMergeRequestEvent(run)) && v.Baseline.Known
	if comparable && !v.Policy.NewFindingsOnly && v.Summary.PreExisting > 0 && !marksPreExisting(v) {
		// Judged before reasons said which findings are old.
		comparable = false
	}
	for i, r := range v.Reasons {
		switch {
		case r.Code == cirun.ReasonOverride:
			r = cirun.GateReason{Code: r.Code, Mode: r.Mode, Message: "an exception for this commit is active"}
		case !findingReason(r):
			// About the run itself: a failed scan, no baseline.
		case !comparable || r.PreExisting || r.Code == cirun.ReasonSecretPreExisting:
			out.withheld[i] = true
			r = cirun.GateReason{Code: r.Code, Mode: r.Mode, PreExisting: r.PreExisting, Message: withheldMessage}
		case r.Code == cirun.ReasonSecret:
			kind := cirun.SanitizeLabel(r.SecretType, 60)
			if strings.TrimSpace(kind) == "" {
				kind = "secret"
			}
			r.Title, r.Fingerprint = "Secret of kind "+kind, ""
		}
		out.Reasons[i] = r
	}
	if v.Override != nil {
		o := *v.Override
		o.Reason = ""
		out.Override = &o
	}
	return &out
}

func marksPreExisting(v *Verdict) bool {
	for _, r := range v.Reasons {
		if r.PreExisting {
			return true
		}
	}
	return false
}

// findingReason reports whether the reason is about one finding.
func findingReason(r cirun.GateReason) bool {
	return isBlockingCode(r.Code) || r.Code == cirun.ReasonSecretPreExisting || r.FindingID != "" || r.File != "" || r.Title != ""
}

// withheldCount is how many reasons' details are withheld.
func (v *Verdict) withheldCount() int {
	n := 0
	for _, w := range v.withheld {
		if w {
			n++
		}
	}
	return n
}

// knownDecided replaces the decision on a result of a public repository.
const knownDecided = "decided"

// JobUpload is an upload's result as the run's own job gets it. The job lists
// the decided results in its summary, so a public repository's job learns
// that they are decided (it leaves them out of its counts and marks them in
// SARIF as before), not how or by which rule.
func JobUpload(run *cirun.Run, res *UploadResult) *UploadResult {
	if run == nil || res == nil || len(res.Known) == 0 || !publicRepository("", run.Visibility) {
		return res
	}
	out := *res
	out.Known = make([]cirun.KnownFinding, len(res.Known))
	for i, k := range res.Known {
		out.Known[i] = cirun.KnownFinding{Index: k.Index, Decision: knownDecided}
	}
	return &out
}
