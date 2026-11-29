package scmapp

// The GitHub App webhook's check_run "rerequested" action: a developer
// pressed "Re-run" on the OpenCTEM gate check of a pull request
// (docs/architecture/ci-gate-rejudge.md). The platform re-judges the pull
// request's head with the decisions made in the platform; nothing is run
// in CI and nothing in the delivery decides the verdict.
//
// Trust: the delivery is verified by signature; only a check this app
// created (check_run.app.id) and named "OpenCTEM gate" counts; the tenant is
// the one the installation is bound to (active only), the repository is
// the delivery's, and the re-judge reads every run tenant-scoped. The worst
// a forged or repeated re-run can do is ask for the same re-judge again,
// which is coalesced and bounded.

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// gateCheckName is the check run the decoration posts (cirun.CheckName).
const gateCheckName = "OpenCTEM gate"

// CheckRerequester queues a re-judge of a pull request's head
// (cirun.Service.CheckRerequested).
type CheckRerequester interface {
	CheckRerequested(ctx context.Context, tenantID shared.ID, repository string, pullRequests []int) error
}

// AppIdentifier names the GitHub App, so only its own checks are taken.
type AppIdentifier interface {
	AppID() int64
}

// SetCheckRerequester enables check re-runs; without it they are
// acknowledged and ignored.
func (s *Service) SetCheckRerequester(r CheckRerequester) { s.rerequest = r }

type checkRunEvent struct {
	Action   string `json:"action"`
	CheckRun struct {
		Name string `json:"name"`
		App  struct {
			ID int64 `json:"id"`
		} `json:"app"`
		PullRequests []struct {
			Number int `json:"number"`
		} `json:"pull_requests"`
	} `json:"check_run"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
}

// handleCheckRunEvent asks for a re-judge of the pull requests a re-run of
// the gate check names.
func (s *Service) handleCheckRunEvent(ctx context.Context, body []byte) error {
	if s.rerequest == nil {
		return nil
	}
	app, ok := s.github.(AppIdentifier)
	if !ok || app.AppID() <= 0 {
		return nil
	}
	var p checkRunEvent
	if err := json.Unmarshal(body, &p); err != nil || p.Action != "rerequested" || p.Installation.ID <= 0 {
		return nil //nolint:nilerr // a verified but unusable delivery is acknowledged and ignored
	}
	if p.CheckRun.Name != gateCheckName || p.CheckRun.App.ID != app.AppID() || len(p.CheckRun.PullRequests) == 0 {
		return nil
	}
	owner, name, found := strings.Cut(strings.ToLower(p.Repository.FullName), "/")
	if !found || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil
	}
	inst, err := s.repo.GetByInstallationID(ctx, scmapp.ProviderGitHub, p.Installation.ID)
	if err != nil {
		if err == scmapp.ErrNotFound { //nolint:errorlint // sentinel returned as is
			return nil
		}
		return err
	}
	// The installation must be active and on the repository's own account.
	if inst.Status != scmapp.StatusActive || !strings.EqualFold(inst.AccountLogin, owner) {
		return nil
	}
	prs := make([]int, 0, len(p.CheckRun.PullRequests))
	for _, pr := range p.CheckRun.PullRequests {
		prs = append(prs, pr.Number)
	}
	return s.rerequest.CheckRerequested(ctx, inst.TenantID, "github.com/"+owner+"/"+name, prs)
}
