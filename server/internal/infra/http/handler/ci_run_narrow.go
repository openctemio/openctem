package handler

import (
	"context"
	"strings"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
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
		Workflow: r.Workflow, PipelineURL: httpURL(r.PipelineURL), Fork: r.Fork,
		Tools: r.Tools, ScanFailures: r.ScanFailures, Status: r.Status, Verdict: r.Verdict,
		EvaluatedAt: r.EvaluatedAt, WouldFail: r.WouldFail, Override: narrowOverride(r.Override),
		ReportsCount: r.ReportsCount, FindingsCount: r.FindingsCount, CreatedAt: r.CreatedAt,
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
		Override: narrowOverride(v.Override), ScanProblems: v.ScanProblems,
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
// break-glass, and without findings:read everything that tells which finding
// a reason is about. Without it only the codes that speak about the run keep
// their words, so a new code is closed until it is placed here.
func narrowReason(r cirun.GateReason, findings bool) cirun.GateReason {
	if r.Code == cirun.ReasonOverride {
		return cirun.GateReason{Code: r.Code, Message: "a break-glass by an administrator lets this commit pass"}
	}
	if findings {
		return r
	}
	switch r.Code {
	case cirun.ReasonScanFailure, cirun.ReasonUploadNotApplied, cirun.ReasonMissingCapability, cirun.ReasonCapabilityFailed,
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
