package handler

// Why a run's targets were or were not scanned, for the person asking
// (docs/specs/why-a-scan-was-allowed.md). The stored record is the tenant's;
// what is answered here names only what the caller may see: counts stay the
// true ones, names of assets outside the caller's data scope are left out and
// counted as hidden.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Status of a run's record.
const (
	scopeDecisionsRecorded = "recorded"
	// The run was created with a record and it could not be stored.
	scopeDecisionsMissing = "missing"
	// Only the scope snapshot exists (runs older than the record).
	scopeDecisionsPartial = "partial"
	scopeDecisionsNone    = "none"
)

// scopeSnapshotWarning is the dispatch warning of a failed write, which
// runs without the scope_record mark carry.
const scopeSnapshotWarning = "the scope snapshot of this run could not be recorded"

// RunScopeDecisionRule is a scope entry or exclusion a group names.
type RunScopeDecisionRule struct {
	ID           string `json:"id"`
	TargetType   string `json:"target_type,omitempty"`
	Pattern      string `json:"pattern,omitempty"`
	MaxTier      string `json:"max_tier,omitempty"`
	Source       string `json:"authorization_source,omitempty"`
	ProgramID    string `json:"program_id,omitempty"`
	LetterID     string `json:"letter_id,omitempty"`
	LetterSHA256 string `json:"letter_sha256,omitempty"`
	// ApprovedBy holds the names of the people who approved the entry.
	ApprovedBy []string `json:"approved_by,omitempty"`
	// UnnamedApprovers counts the approvers who have no name.
	UnnamedApprovers int        `json:"unnamed_approvers,omitempty"`
	ApprovedAt       *time.Time `json:"approved_at,omitempty"`
	// Withheld: the caller may not see what the rule says.
	Withheld bool `json:"withheld,omitempty"`
}

// RunScopeDecisionGroup is the targets with one decision, reason and rule.
type RunScopeDecisionGroup struct {
	Decision string   `json:"decision" enums:"refused,excluded,undecided,no_entry,in_scope_letter,in_scope_entry"`
	Reason   string   `json:"reason,omitempty"`
	RuleID   string   `json:"rule_id,omitempty"`
	Count    int      `json:"count"`
	Names    []string `json:"names"`
	// Hidden counts recorded names the caller may not see.
	Hidden int `json:"hidden,omitempty"`
	// Cut: the record names fewer targets than Count.
	Cut bool `json:"cut,omitempty"`
}

// RunScopeDecisionsResponse is why a run was allowed to scan what it did.
type RunScopeDecisionsResponse struct {
	Status         string                  `json:"status" enums:"recorded,missing,partial,none"`
	RecordedAt     *time.Time              `json:"recorded_at,omitempty"`
	SnapshotSHA256 string                  `json:"snapshot_sha256,omitempty"`
	Targets        int                     `json:"targets"`
	Unchecked      int                     `json:"unchecked,omitempty"`
	Groups         []RunScopeDecisionGroup `json:"groups"`
	Rules          []RunScopeDecisionRule  `json:"rules"`
	Cut            bool                    `json:"cut,omitempty"`
}

// GetRunScopeDecisions handles GET /api/v1/scan-runs/{id}/scope-decisions
// @Summary      Why a run was allowed to scan its targets
// @Description  The decision recorded for the run's targets when it was created: in scope by an entry or an authorization letter, undecided, excluded or refused, with the rule and who approved it. Counts are always the full numbers; names are bounded and names of assets outside the caller's data scope are left out and counted as hidden. Needs scans:read and either scope:read or programs:read; a run the caller may not see answers 404.
// @Tags         Scans
// @Produce      json
// @Param        id   path      string  true  "Run ID"
// @Success      200  {object}  RunScopeDecisionsResponse
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-runs/{id}/scope-decisions [get]
func (h *ScanWorkflowHandler) GetRunScopeDecisions(w http.ResponseWriter, r *http.Request) {
	if h.scopeSnapshots == nil {
		apierror.NotFound("Scope decisions").WriteJSON(w)
		return
	}
	run, ok := h.guardedRun(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tenantID, err := shared.IDFromString(middleware.GetTenantID(ctx))
	if err != nil {
		apierror.NotFound("Run").WriteJSON(w)
		return
	}
	resp, err := h.runScopeDecisions(ctx, tenantID, run)
	if err != nil {
		h.logger.Warn("scope decisions read failed", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		apierror.InternalServerError("Scope decisions read failed").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *ScanWorkflowHandler) runScopeDecisions(ctx context.Context, tenantID shared.ID, run *scanrundom.Run) (*RunScopeDecisionsResponse, error) {
	resp := &RunScopeDecisionsResponse{Groups: []RunScopeDecisionGroup{}, Rules: []RunScopeDecisionRule{}}
	snap, err := h.scopeSnapshots.GetForRun(ctx, tenantID, run.ID)
	switch {
	case err == nil:
		resp.SnapshotSHA256 = snap.SHA256
	case !errors.Is(err, shared.ErrNotFound): //errmap:ok a run without a snapshot is a status, not an error
		return nil, err
	}
	rec, err := h.scopeSnapshots.DecisionsForRun(ctx, tenantID, run.ID)
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok a run without a record answers 200 with its status
		switch {
		case scopeRecordExpected(run.Context):
			resp.Status = scopeDecisionsMissing
		case snap != nil:
			resp.Status = scopeDecisionsPartial
			resp.RecordedAt = &snap.TakenAt
		default:
			resp.Status = scopeDecisionsNone
		}
		return resp, nil
	}
	if err != nil {
		return nil, err
	}
	var body scopedom.RunDecisions
	if err := json.Unmarshal(rec.Body, &body); err != nil {
		return nil, err
	}
	resp.Status, resp.RecordedAt = scopeDecisionsRecorded, &rec.RecordedAt
	resp.Targets, resp.Unchecked, resp.Cut = body.Targets, body.Unchecked, body.Cut
	if err := h.discloseDecisions(ctx, tenantID, &body, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// scopeRecordExpected reports whether the run was created with a record.
func scopeRecordExpected(runContext map[string]any) bool {
	if marked, _ := runContext[scanrundom.RunContextKeyScopeRecord].(bool); marked {
		return true
	}
	switch warnings := runContext["dispatch_warnings"].(type) {
	case []string:
		return slices.Contains(warnings, scopeSnapshotWarning)
	case []any:
		return slices.Contains(warnings, any(scopeSnapshotWarning))
	}
	return false
}

// discloseDecisions puts into resp what of the record the caller may see.
func (h *ScanWorkflowHandler) discloseDecisions(ctx context.Context, tenantID shared.ID, body *scopedom.RunDecisions, resp *RunScopeDecisionsResponse) error {
	// An unknown data scope is refused, never read as "everything".
	scope, err := h.runAssetScope(ctx, tenantID)
	if err != nil {
		return err
	}
	var asked []string
	for _, g := range body.Groups {
		for _, name := range g.Names {
			asked = append(asked, nameKeys(name)...)
		}
	}
	for _, rule := range body.Rules {
		asked = append(asked, nameKeys(rule.Pattern)...)
	}
	slices.Sort(asked)
	visible, err := h.scopeSnapshots.AssetNameVisibility(ctx, tenantID, scope, slices.Compact(asked))
	if err != nil {
		return err
	}

	excluded := map[string]bool{}
	namedUnder := map[string]bool{}
	for _, g := range body.Groups {
		out := RunScopeDecisionGroup{Decision: g.Decision, Reason: g.Reason, RuleID: g.RuleID, Count: g.Count,
			Names: []string{}, Cut: g.Cut}
		for _, name := range g.Names {
			if mayName(name, scope, visible) {
				out.Names = append(out.Names, name)
			} else {
				out.Hidden++
			}
		}
		if g.RuleID != "" {
			excluded[g.RuleID] = excluded[g.RuleID] || g.Decision == scopedom.DecisionExcluded
			namedUnder[g.RuleID] = namedUnder[g.RuleID] || len(out.Names) > 0
		}
		resp.Groups = append(resp.Groups, out)
	}

	names := h.approverNames(ctx, body.Rules)
	access, err := h.programAccess(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, rule := range body.Rules {
		out := RunScopeDecisionRule{ID: rule.ID}
		switch {
		// An exclusion is the organization's scope configuration.
		case excluded[rule.ID] && !access.readsScope,
			// An entry of a program the caller may not read, and without
			// scope:read any entry but of their own programs.
			!excluded[rule.ID] && !access.mayRead(rule.ProgramID),
			hiddenAsset(rule.Pattern, visible),
			// A program's entry says what a private program covers.
			rule.ProgramID != "" && scope != nil && !namedUnder[rule.ID]:
			out.Withheld = true
		default:
			out.TargetType, out.Pattern, out.MaxTier, out.Source = rule.TargetType, rule.Pattern, rule.MaxTier, rule.Source
			out.ProgramID, out.LetterID, out.LetterSHA256, out.ApprovedAt = rule.ProgramID, rule.LetterID, rule.LetterSHA256, rule.ApprovedAt
			for _, id := range rule.ApprovedBy {
				switch n, found := names[id]; {
				case n != "":
					out.ApprovedBy = append(out.ApprovedBy, n)
				case found:
					out.UnnamedApprovers++
				}
			}
		}
		resp.Rules = append(resp.Rules, out)
	}
	return nil
}

// approverNames resolves the approvers of the rules, "" for one without a
// name; a failed lookup leaves them out.
func (h *ScanWorkflowHandler) approverNames(ctx context.Context, rules []scopedom.DecisionRule) map[string]string {
	out := map[string]string{}
	var ids []shared.ID
	seen := map[string]bool{}
	for _, rule := range rules {
		for _, s := range rule.ApprovedBy {
			if id, err := shared.IDFromString(s); err == nil && !seen[s] {
				seen[s] = true
				ids = append(ids, id)
			}
		}
	}
	if h.users == nil || len(ids) == 0 {
		return out
	}
	found, err := h.users.GetByIDs(ctx, ids)
	if err != nil {
		h.logger.Warn("failed to resolve scope approver names", "error", logger.SanitizeError(err))
		return out
	}
	for _, u := range found {
		if u == nil {
			continue
		}
		// Never the e-mail address: a person without a name is counted.
		out[u.ID().String()] = strings.TrimSpace(u.Name())
	}
	return out
}

// mayName reports whether the caller may read a target's name. A caller
// limited to their scope rows reads the names of assets they see and no
// other; anyone else reads every name except those of assets hidden from them.
func mayName(name string, scope *shared.DataScope, visible map[string]bool) bool {
	known := false
	for _, k := range nameKeys(name) {
		seen, isAsset := visible[k]
		if isAsset && !seen {
			return false
		}
		known = known || isAsset
	}
	return known || !scope.Restricted()
}

// hiddenAsset reports whether name is of an asset the caller may not see.
func hiddenAsset(name string, visible map[string]bool) bool {
	for _, k := range nameKeys(name) {
		if seen, isAsset := visible[k]; isAsset && !seen {
			return true
		}
	}
	return false
}

// nameKeys are the asset names a target may stand for, in lower case: itself
// and, for a URL or a host with a port or a path, its host.
func nameKeys(target string) []string {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return nil
	}
	keys := []string{t}
	host := ""
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil {
			host = u.Hostname()
		}
	} else {
		rest, _, _ := strings.Cut(t, "/")
		if h, _, err := net.SplitHostPort(rest); err == nil {
			host = h
		} else {
			host = rest
		}
	}
	if host = strings.TrimSuffix(host, "."); host != "" && host != t {
		keys = append(keys, host)
	}
	return keys
}
