package handler

// The findings tools as the assistant reads them: the MCP tools with the
// Findings page's default filters (docs/specs/in-product-assistant.md, R18), so
// an answer and the page agree. What the default leaves out is counted in the
// person's own data scope and named in left_out.

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const practiceCompliance = "compliance"

// informationalPreference resolves whether the person's work views show
// informational findings (*finding.VulnerabilityService).
type informationalPreference interface {
	IncludeInformational(ctx context.Context, tenantID string, memberChoice *bool) bool
}

// findingListDefault is what the Findings page leaves out for a set of
// arguments (web: features/findings/lib/quick-views.ts, practices).
type findingListDefault struct {
	compliance, informational bool
	// closed: only the open ones are listed because no state was named.
	closed bool
}

// applyListDefault fills in the page's defaults where the arguments leave them
// open, and reports what they leave out. A filter in the search syntax may name
// the same fields: it then decides.
func applyListDefault(a *findingListArgs, includeInformational bool) findingListDefault {
	filter := strings.ToLower(a.Filter)
	says := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(filter, w) {
				return true
			}
		}
		return false
	}
	if a.State == "" && a.Status == "" && !says(argState, argStatus) {
		a.State = vulnerability.FindingLensOpen
	}
	var d findingListDefault
	if a.Practice == "" && a.ExclPractice == "" && a.ComplianceRes == "" && !says("practice", practiceCompliance) {
		a.ExclPractice, d.compliance = practiceCompliance, true
	}
	open := strings.EqualFold(a.State, vulnerability.FindingLensOpen) && !includeInformational
	if a.Severity == "" && a.Informational == nil && !says("severity", "informational") &&
		(open || strings.EqualFold(a.Status, string(vulnerability.FindingStatusNew))) {
		no := false
		a.Informational, d.informational = &no, true
	}
	return d
}

// sessionFindingTools are list_findings and finding_stats with the page's
// defaults; they take the place of the registry's in the person's view.
func (h *MCPHandler) sessionFindingTools() []mcpTool {
	return []mcpTool{
		{
			Name: toolNameListFindings,
			Description: "The findings you can see, as the Findings page shows them: open ones, without compliance checks and " +
				"usually without informational ones; left_out counts those. state=all, severity=info or practice=compliance " +
				"shows them. Comma lists are OR within a filter; filters are ANDed. Paged: page and limit, with total. The " +
				"same CVE can have another status on another asset." + mcpUntrustedHint,
			InputSchema:  json.RawMessage(mcpFindingListSchema),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.sessionListFindings,
		},
		{
			Name: toolNameFindingStats,
			Description: "Counts of the findings you can see: by severity and status, open known-exploited, high EPSS, past " +
				"deadline. open and the open counts are what the Findings page shows; left_out counts the open ones it " +
				"leaves out (informational, compliance checks).",
			InputSchema:  json.RawMessage(`{"type":"object","properties":{}}`),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.sessionFindingStats,
		},
	}
}

func (h *MCPHandler) includesInformational(ctx context.Context, tenantID string) bool {
	pref, ok := h.findings.(informationalPreference)
	if !ok {
		return false
	}
	var choice *bool
	if u := middleware.GetLocalUser(ctx); u != nil {
		choice = u.Preferences().FindingsIncludeInformational
	}
	return pref.IncludeInformational(ctx, tenantID, choice)
}

func (h *MCPHandler) sessionListFindings(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a findingListArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	return h.listFindingsAsPage(ctx, tenantID, a)
}

func (h *MCPHandler) sessionFindingStats(ctx context.Context, tenantID string, _ json.RawMessage) (any, error) {
	a := findingListArgs{State: vulnerability.FindingLensOpen}
	d := applyListDefault(&a, h.includesInformational(ctx, tenantID))
	out, err := h.findingStats(ctx, tenantID, findingListArgs{ExclPractice: a.ExclPractice, Informational: a.Informational})
	if err != nil {
		return nil, err
	}
	return out, h.addLeftOut(ctx, tenantID, a, d, out)
}

// addLeftOut counts what the default left out: the same read, as the same
// person, with the one condition turned around.
func (h *MCPHandler) addLeftOut(ctx context.Context, tenantID string, a findingListArgs, d findingListDefault, out map[string]any) error {
	left := map[string]int64{}
	count := func(kind string, b findingListArgs) error {
		b.Page, b.Limit = 1, 1
		res, err := h.listFindings(ctx, tenantID, b)
		if err != nil {
			return err
		}
		left[kind], _ = res["total"].(int64)
		return nil
	}
	if d.compliance {
		b := a
		b.ExclPractice, b.Practice, b.Informational = "", practiceCompliance, nil
		if err := count("compliance_checks", b); err != nil {
			return err
		}
	}
	if d.informational {
		b, yes := a, true
		b.Informational = &yes
		if err := count("informational", b); err != nil {
			return err
		}
	}
	if d.closed {
		b := a
		b.State = vulnerability.FindingLensClosed
		if err := count("closed", b); err != nil {
			return err
		}
	}
	if len(left) > 0 {
		out["left_out"] = left
	}
	return nil
}
