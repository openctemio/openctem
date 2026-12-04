package cirun

// GitLab merge request pipelines (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md).
//
// The ID token of a GitLab merge request pipeline (pipeline_source
// "merge_request_event") carries the merge request's source branch as its
// ref claim, never refs/merge-requests/<iid>/..., so the run has no merge
// request number and names a branch it does not judge (a fork's "main"
// merging into ours is named "main"). The merge request is read from GitLab
// by the pipeline id the token signs, through the organization's connection:
// nothing the job sends chooses it.

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	scmappsvc "github.com/openctemio/openctem/server/internal/app/scmapp"
	"github.com/openctemio/openctem/server/internal/infra/scm/gitlabapi"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// gitlabMergeRequestSource is the pipeline_source of a GitLab merge request
// pipeline (detached, merged results or merge train).
const gitlabMergeRequestSource = "merge_request_event"

var gitlabMergeRequestRefRE = regexp.MustCompile(`^refs/merge-requests/([0-9]{1,10})/(head|merge|train)$`)

// gitlabMergeRequestEvent reports whether the run is a GitLab merge request
// pipeline.
func gitlabMergeRequestEvent(run *cirun.Run) bool {
	return run != nil && run.Provider == cirun.ProviderGitLab && run.Event == gitlabMergeRequestSource
}

// defaultBranchRun reports whether the run counts as a run of the default
// branch for the gate: never a GitLab merge request pipeline, whatever
// branch its token names (the source branch of a fork can be called like
// the default branch).
func defaultBranchRun(run *cirun.Run) bool {
	return run.IsDefaultBranch && !run.Fork && !gitlabMergeRequestEvent(run)
}

// gitlabMergeRequestRun returns the run with its merge request number and
// GitLab's ref for it when the run is a GitLab merge request pipeline whose
// token named only the source branch: GitLab is asked for the pipeline the
// token signs (pipeline_id), which must be on the run's verified commit and
// started by a merge request (source merge_request_event), and its ref names
// the merge request. Otherwise (a run that names its merge
// request already, any other run, a pipeline GitLab does not show, another
// commit) the run is returned unchanged. A code-host error is returned.
func gitlabMergeRequestRun(ctx context.Context, api scmappsvc.GitLabAPI, project string, run *cirun.Run) (*cirun.Run, error) {
	if run.PullRequest != "" || !gitlabMergeRequestEvent(run) || !run.CommitVerified || run.CommitSHA == "" {
		return run, nil
	}
	// The token's pipeline_id; a run without a numeric one names no pipeline.
	id, perr := strconv.ParseInt(run.ExternalRunID, 10, 64)
	if perr != nil || id <= 0 {
		return run, nil //nolint:nilerr // no pipeline to ask GitLab about
	}
	p, err := api.GetPipeline(ctx, project, id)
	if err != nil && !pipelineNotFound(err) {
		return nil, err
	}
	// GitLab must also say the pipeline was started by a merge request: a
	// branch or tag pipeline never takes a merge request number from its ref.
	if p == nil || p.ID != id || !strings.EqualFold(p.SHA, run.CommitSHA) || p.Source != gitlabMergeRequestSource {
		return run, nil
	}
	m := gitlabMergeRequestRefRE.FindStringSubmatch(p.Ref)
	if m == nil {
		return run, nil
	}
	cp := *run
	cp.PullRequest, cp.Ref = m[1], p.Ref
	return &cp, nil
}

// pipelineNotFound: GitLab does not show the pipeline (deleted, or not
// visible to the token): the run stays as its token names it.
func pipelineNotFound(err error) bool {
	var se *gitlabapi.StatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}
