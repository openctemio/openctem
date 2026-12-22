package cirun

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A pull or merge request can bring another repository's changes: a fork's
// request runs with the base repository's identity on a private repository
// that allows it, or when a member starts its pipeline. The job's token does
// not say so. What such a run reports stays on the request; a secret becomes
// an organization finding with a rotation task only when the code host says
// that the changes come from the repository itself (RFC-051 section 5).

// OriginChecker asks the code host whether a pull or merge request's changes
// come from the repository itself.
type OriginChecker interface {
	// SameRepository is false when they do not, and when nobody can tell (no
	// installation or connection, a deleted fork, an unknown request). A
	// code-host failure is an error.
	SameRepository(ctx context.Context, run *cirun.Run) (bool, error)
}

// SetOriginChecker wires the check. Without it no request's origin is known.
func (s *Service) SetOriginChecker(o OriginChecker) { s.origins = o }

// requestRun reports whether the run is of a pull or merge request.
func requestRun(run *cirun.Run) bool { return run.PullRequest != "" || gitlabMergeRequestEvent(run) }

// ownChanges reports whether what the run judged is known to come from the
// repository itself: any run that is not of a request, else as the code host
// says. A failure is logged; the verdict asks once more.
func (s *Service) ownChanges(ctx context.Context, run *cirun.Run) bool {
	if run.Fork {
		return false
	}
	if !requestRun(run) {
		return true
	}
	if s.origins == nil {
		return false
	}
	ok, err := s.origins.SameRepository(ctx, run)
	if err != nil {
		s.log.Warn("ci run: the request's origin could not be read", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return false
	}
	return ok
}

// SameRepository (see OriginChecker).
func (j *DecorationJob) SameRepository(ctx context.Context, run *cirun.Run) (bool, error) {
	if owner, repo, ok := GitHubRepository(run.Repository); ok && run.Provider == cirun.ProviderGitHub {
		return j.sameGitHubRepository(ctx, run, owner, repo)
	}
	if run.Provider == cirun.ProviderGitLab {
		return j.sameGitLabProject(ctx, run)
	}
	return false, nil
}

func (j *DecorationJob) sameGitHubRepository(ctx context.Context, run *cirun.Run, owner, repo string) (bool, error) {
	n := pullRequestNumber(run.PullRequest)
	if n <= 0 || j.github == nil || j.installs == nil {
		return false, nil
	}
	inst, err := j.installs.ActiveForAccount(ctx, run.TenantID, scmapp.ProviderGitHub, owner)
	if errors.Is(err, scmapp.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	pr, err := j.github.GetPullRequest(ctx, inst.InstallationID, owner, repo, n)
	if err != nil {
		return false, err
	}
	return pr != nil && pr.Head.Repo != nil && pr.Base.Repo.ID > 0 && pr.Head.Repo.ID == pr.Base.Repo.ID, nil
}

func (j *DecorationJob) sameGitLabProject(ctx context.Context, run *cirun.Run) (bool, error) {
	host, project, found := gitlabRunProject(run)
	if !found || host == "" || project == "" || j.gitlab == nil {
		return false, nil
	}
	api, _, err := j.gitlab.GitLabClientFor(ctx, run.TenantID, host, project)
	if errors.Is(err, scmapp.ErrNotFound) || errors.Is(err, scmapp.ErrAmbiguousGitLab) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if run, err = gitlabMergeRequestRun(ctx, api, project, run); err != nil {
		return false, err
	}
	n := pullRequestNumber(run.PullRequest)
	if n <= 0 {
		return false, nil
	}
	mr, err := api.MergeRequest(ctx, project, n)
	if err != nil {
		return false, err
	}
	return mr != nil && mr.TargetProjectID > 0 && mr.SourceProjectID == mr.TargetProjectID, nil
}
