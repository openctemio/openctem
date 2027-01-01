package handler

import (
	"context"
	"regexp"
	"strings"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// mayReadCIRuns reports whether the caller may read CI runs at all: with the
// wide CI permission or the narrow one for runs only.
func mayReadCIRuns(ctx context.Context) bool {
	return middleware.HasPermission(ctx, permission.CIRead.String()) ||
		middleware.HasPermission(ctx, permission.CIRunsRead.String())
}

// ciRunFor is the run as this caller may see it. The data scope was checked
// before.
func ciRunFor(ctx context.Context, r *cirun.Run, withDetail bool) CIRunResponse {
	full := toCIRunResponse(r, withDetail)
	if middleware.HasPermission(ctx, permission.CIRead.String()) {
		return full
	}
	return narrowCIRun(full, middleware.HasPermission(ctx, permission.FindingsRead.String()))
}

// narrowCIRun keeps what the person who fixes needs: which run, what it said
// and why. It is a list of what stays, so a field added to CIRunResponse is
// left out here until somebody decides otherwise. Left out: the trust
// configuration, pipeline and environment (how CI is connected), the person
// who started the run, the break-glass reason and author, and what happened
// at the code host.
func narrowCIRun(r CIRunResponse, findings bool) CIRunResponse {
	out := CIRunResponse{
		ID: r.ID, RepositoryAssetID: r.RepositoryAssetID, Provider: r.Provider, Repository: r.Repository,
		Ref: r.Ref, Branch: r.Branch, CommitSHA: r.CommitSHA, CommitVerified: r.CommitVerified,
		PullRequest: r.PullRequest, DefaultBranch: r.DefaultBranch, IsDefaultBranch: r.IsDefaultBranch,
		Event: r.Event, ExternalRunID: r.ExternalRunID, RunAttempt: r.RunAttempt, ExternalJobID: r.ExternalJobID,
		Workflow: ownWorkflow(r.Repository, r.Workflow), PipelineURL: httpURL(r.PipelineURL), Fork: r.Fork,
		Tools: knownTools(r.Tools), ScanFailures: r.ScanFailures, Status: r.Status, Verdict: r.Verdict,
		EvaluatedAt: r.EvaluatedAt, WouldFail: r.WouldFail, Override: narrowOverride(r.Override),
		ReportsCount: r.ReportsCount, FindingsCount: r.FindingsCount, CreatedAt: r.CreatedAt,
		CloseRefusal: r.CloseRefusal,
	}
	if r.VerdictDetail != nil {
		out.VerdictDetail = narrowVerdict(r.VerdictDetail, findings)
	}
	return out
}

// narrowOverride says that a break-glass applies and until when: its reason
// is free text of an administrator and may name people.
func narrowOverride(o *cirun.GateOverrideView) *cirun.GateOverrideView {
	if o == nil {
		return nil
	}
	return &cirun.GateOverrideView{ExpiresAt: o.ExpiresAt}
}

// narrowVerdict leaves the gate policy empty: what the organization blocks
// on belongs to the wide permission.
func narrowVerdict(v *cirunapp.Verdict, findings bool) *cirunapp.Verdict {
	out := &cirunapp.Verdict{RunID: v.RunID, GateVerdict: cirun.GateVerdict{
		Verdict: v.Verdict, WouldFail: v.WouldFail, Summary: v.Summary, Baseline: v.Baseline,
		Override: narrowOverride(v.Override), ScanProblems: knownProblems(v.ScanProblems),
		Reasons: make([]cirun.GateReason, 0, len(v.Reasons)),
	}, Links: cirunapp.VerdictLinks{Run: v.Links.Run}}
	if v.Revision != nil {
		out.Revision = &cirun.RevisionView{Number: v.Revision.Number, Cause: v.Revision.Cause,
			Previous: v.Revision.Previous, At: v.Revision.At}
	}
	if findings {
		out.Links.Findings = v.Links.Findings
	}
	for i := range v.Reasons {
		out.Reasons = append(out.Reasons, narrowReason(v.Reasons[i], findings))
	}
	return out
}

// narrowReason leaves out what the caller may not read: the words of a
// break-glass, the limits of the gate policy, and without findings:read
// everything that tells which finding a reason is about. Without it only the
// codes that speak about the run keep their words (the platform writes them
// from counts, branch names and fixed lists), so a new code is closed until it
// is placed here.
func narrowReason(r cirun.GateReason, findings bool) cirun.GateReason {
	switch r.Code {
	case cirun.ReasonOverride:
		return cirun.GateReason{Code: r.Code, Message: "a break-glass by an administrator lets this commit pass"}
	case cirun.ReasonCapabilityFailed:
		// Its text repeats what the job sent; scan_problems says which scan.
		return cirun.GateReason{Code: r.Code, Message: "a scan did not fully reach the platform: the run cannot be judged"}
	case cirun.ReasonSeverity, cirun.ReasonEPSS:
		r.Message, _, _ = strings.Cut(r.Message, " is at or above ")
	}
	if findings {
		return r
	}
	switch r.Code {
	case cirun.ReasonScanFailure, cirun.ReasonUploadNotApplied, cirun.ReasonMissingCapability,
		cirun.ReasonNoResults, cirun.ReasonNotJudged, cirun.ReasonNoBaseline, cirun.ReasonBaselineEstablished,
		cirun.ReasonTooManyFindings, cirun.ReasonNotShown:
		// The link leads to the findings, and the text repeats it.
		if r.URL != "" {
			r.Message, r.URL = strings.TrimSuffix(r.Message, ": "+r.URL), ""
		}
		return r
	}
	return cirun.GateReason{Code: r.Code, Severity: r.Severity, Count: r.Count, Mode: r.Mode, PreExisting: r.PreExisting,
		Message: "a finding; its details need the permission to view findings"}
}

// plainVersion is a release number: no suffix, and not four parts, which
// could be an address.
var plainVersion = regexp.MustCompile(`^v?[0-9]{1,6}(\.[0-9]{1,6}){0,2}$`)

// knownTools keeps the scanners the platform knows by name. The job sends the
// name and the version, so either could be any text.
func knownTools(in []CIToolLabel) []CIToolLabel {
	out := make([]CIToolLabel, 0, len(in))
	for _, t := range in {
		name := ingest.KnownToolName(t.Name)
		if name == "" {
			continue
		}
		if !plainVersion.MatchString(t.Version) {
			t.Version = ""
		}
		out = append(out, CIToolLabel{Name: name, Version: t.Version})
	}
	return out
}

// knownProblems keeps the fixed words of a scan problem and replaces the rest:
// the job sends all four.
func knownProblems(in []cirun.CapabilityState) []cirun.CapabilityState {
	out := make([]cirun.CapabilityState, 0, len(in))
	for _, p := range in {
		c := cirun.CapabilityState{Name: "unknown", Tool: ingest.KnownToolName(p.Tool), State: problemFailed}
		if cirun.Capability(p.Name).IsValid() {
			c.Name = p.Name
		}
		if p.State == cirunapp.CapabilityCarried || scanProblemState.MatchString(p.State) {
			c.State = p.State
		}
		if scanProblemReason.MatchString(p.Reason) {
			c.Reason = p.Reason
		}
		out = append(out, c)
	}
	return out
}

// problemFailed is the state shown for a word the platform does not know.
const problemFailed = "failed"

// scanProblemState are the state words of the CI runner.
var scanProblemState = regexp.MustCompile(`^(failed|partial|not_uploaded|missing)$`)

// scanProblemReason are the reason words of the CI runner.
var scanProblemReason = regexp.MustCompile(`^(scan_failed|timeout|redaction_failed|cache_in_checkout|tool_missing|` +
	`no_oidc|not_configured|refused|network|error|http_[0-9]{3})$`)

// ownWorkflow is the path of the pipeline definition inside the run's own
// repository. A definition kept in another repository would name it.
func ownWorkflow(repository, workflow string) string {
	_, path, _ := strings.Cut(repository, "/") // without the code host
	for _, own := range []string{repository, path} {
		if n := len(own) + 1; own != "" && len(workflow) > n && strings.EqualFold(workflow[:n], own+"/") {
			return strings.TrimLeft(workflow[n:], "/")
		}
	}
	return ""
}
