package handler

import (
	"context"
	"net/url"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingProvenanceLister reads where a finding was seen: its branches and
// the CI runs that reported it (tenant-scoped).
type FindingProvenanceLister interface {
	ListFindingBranches(ctx context.Context, tenantID, findingID shared.ID, limit int) ([]vulnerability.BranchSighting, error)
	ListFindingRuns(ctx context.Context, tenantID shared.ID, fingerprint string, scope *shared.DataScope, limit int) ([]vulnerability.RunSighting, *vulnerability.RunSighting, error)
}

// SetProvenanceLister wires the provenance of the single-finding response
// and the data scope its CI runs follow. Safe after construction; a nil
// lister leaves the provenance out.
func (h *VulnerabilityHandler) SetProvenanceLister(l FindingProvenanceLister, ds DataScopeEnforcer) {
	h.provenance, h.provenanceScope = l, ds
}

// findingRuns lists the runs that reported the finding: every one for a
// caller with scans:ci:read, those of the repositories in the data scope for
// the permission to read runs only (a person can open a finding through a
// task without its repository being in their scope).
func (h *VulnerabilityHandler) findingRuns(ctx context.Context, tenantID shared.ID, fingerprint string) ([]vulnerability.RunSighting, *vulnerability.RunSighting, error) {
	var scope *shared.DataScope
	if !middleware.HasPermission(ctx, permission.CIRead.String()) {
		if h.provenanceScope == nil {
			return nil, nil, nil // no scope to check against: nothing, not everything
		}
		var err error
		if scope, err = resolveDataScope(ctx, h.provenanceScope, tenantID); err != nil {
			return nil, nil, err
		}
	}
	return h.provenance.ListFindingRuns(ctx, tenantID, fingerprint, scope, provenanceRunCap)
}

// BranchStaleAfterReader returns after how many days an open branch
// occurrence reads "not scanned since" for the tenant (its branch state
// setting, the default when unset or unreadable).
type BranchStaleAfterReader interface {
	BranchStaleAfterDays(ctx context.Context, tenantID shared.ID) int
}

// SetBranchStaleAfterReader wires the organization's branch state setting.
// Nil uses the default.
func (h *VulnerabilityHandler) SetBranchStaleAfterReader(r BranchStaleAfterReader) {
	h.branchStaleAfter = r
}

// Branch states of a finding (FindingBranchResponse.State).
const (
	BranchStateOpen       = "open"
	BranchStateFixed      = "fixed"
	BranchStateNotScanned = "not_scanned"
)

// branchState is an occurrence's state for a person: fixed there, open and
// seen within staleAfter, or not scanned since it was last seen (its state
// on that branch is unknown). Display only: it changes no status.
func branchState(status string, lastSeen, now time.Time, staleAfter time.Duration) string {
	switch {
	case status != BranchStateOpen:
		return BranchStateFixed
	case now.Sub(lastSeen) > staleAfter:
		return BranchStateNotScanned
	default:
		return BranchStateOpen
	}
}

// FindingProvenance says where and when a finding was seen: on which
// branches (first and last commit each) and, for a caller who may read CI
// runs, which pipelines reported it, the first one included. Run actors and
// tokens are never part of it.
type FindingProvenance struct {
	Branches []FindingBranchResponse `json:"branches,omitempty"`
	Runs     []FindingRunResponse    `json:"runs,omitempty"`
	FirstRun *FindingRunResponse     `json:"first_run,omitempty"`
	// StaleAfterDays is the organization's branch state setting the
	// branches' state was computed with.
	StaleAfterDays int `json:"stale_after_days,omitempty"`
}

// FindingBranchResponse is one branch a finding was seen on.
type FindingBranchResponse struct {
	Name        string `json:"name"`
	IsDefault   bool   `json:"is_default"`
	IsProtected bool   `json:"is_protected"`
	Status      string `json:"status"`
	// State is open, fixed or not_scanned (open, but last seen longer ago
	// than the organization's branch state setting).
	State       string     `json:"state"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
	FirstCommit string     `json:"first_commit,omitempty"`
	LastCommit  string     `json:"last_commit,omitempty"`
}

// FindingRunResponse is one CI run that reported a finding.
type FindingRunResponse struct {
	ID              string    `json:"id"`
	Provider        string    `json:"provider"`
	ExternalRunID   string    `json:"external_run_id,omitempty"`
	PipelineURL     string    `json:"pipeline_url,omitempty"`
	Branch          string    `json:"branch,omitempty"`
	CommitSHA       string    `json:"commit_sha,omitempty"`
	PullRequest     string    `json:"pull_request,omitempty"`
	IsDefaultBranch bool      `json:"is_default_branch"`
	Event           string    `json:"event,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

const (
	provenanceBranchCap = 20
	provenanceRunCap    = 5
)

func toFindingRunResponse(s vulnerability.RunSighting) FindingRunResponse {
	return FindingRunResponse{
		ID: s.ID, Provider: s.Provider, ExternalRunID: s.ExternalRunID, PipelineURL: httpURL(s.PipelineURL),
		Branch: s.Branch, CommitSHA: s.CommitSHA, PullRequest: s.PullRequest,
		IsDefaultBranch: s.IsDefaultBranch, Event: s.Event, CreatedAt: s.CreatedAt,
	}
}

// httpURL keeps an http(s) URL with a host and drops anything else.
func httpURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != schemeHTTPS && u.Scheme != schemeHTTP) || u.Host == "" || u.User != nil {
		return ""
	}
	return raw
}

func (h *VulnerabilityHandler) enrichFindingWithProvenance(ctx context.Context, tenantID string, f *vulnerability.Finding, resp *FindingResponse) {
	if h.provenance == nil {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	var p FindingProvenance
	branches, err := h.provenance.ListFindingBranches(ctx, tid, f.ID(), provenanceBranchCap)
	if err != nil {
		h.logger.Debug("failed to list finding branches", "finding_id", f.ID().String(), "error", err)
	}
	if len(branches) > 0 {
		p.StaleAfterDays = tenantdom.DefaultBranchStaleAfterDays
		if h.branchStaleAfter != nil {
			p.StaleAfterDays = h.branchStaleAfter.BranchStaleAfterDays(ctx, tid)
		}
	}
	now := time.Now()
	staleAfter := time.Duration(p.StaleAfterDays) * 24 * time.Hour
	for _, b := range branches {
		p.Branches = append(p.Branches, FindingBranchResponse{
			Name: b.Name, IsDefault: b.IsDefault, IsProtected: b.IsProtected, Status: b.Status,
			State:       branchState(b.Status, b.LastSeenAt, now, staleAfter),
			FirstSeenAt: b.FirstSeenAt, LastSeenAt: b.LastSeenAt, ResolvedAt: b.ResolvedAt,
			FirstCommit: b.FirstCommit, LastCommit: b.LastCommit,
		})
	}
	// CI runs are CI data: listed only for a caller who may read CI runs.
	if f.Fingerprint() != "" && mayReadCIRuns(ctx) {
		runs, first, err := h.findingRuns(ctx, tid, f.Fingerprint())
		if err != nil {
			h.logger.Debug("failed to list finding runs", "finding_id", f.ID().String(), "error", err)
		}
		for _, r := range runs {
			p.Runs = append(p.Runs, toFindingRunResponse(r))
		}
		if first != nil {
			fr := toFindingRunResponse(*first)
			p.FirstRun = &fr
		}
	}
	if len(p.Branches) == 0 && len(p.Runs) == 0 {
		return
	}
	resp.Provenance = &p
}
