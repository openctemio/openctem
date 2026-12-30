package handler

// The findings tools as the assistant reads them: the MCP tools with the
// Findings page's default filters (docs/specs/in-product-assistant.md, R18), so
// an answer and the page agree. What the default leaves out is counted in the
// person's own data scope and named in left_out.

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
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
	// A turn is never a closed finding's: naming one names the state.
	turn := a.Turn != ""
	if a.State == "" && a.Status == "" && !turn && !says(argState, argStatus) {
		a.State = vulnerability.FindingLensOpen
	}
	var d findingListDefault
	if a.Practice == "" && a.ExclPractice == "" && a.ComplianceRes == "" && !says("practice", practiceCompliance) {
		a.ExclPractice, d.compliance = practiceCompliance, true
	}
	open := (turn || strings.EqualFold(a.State, vulnerability.FindingLensOpen)) && !includeInformational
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
			Description: "Counts of the findings you can see. " + mcpFindingStatsNote +
				"open is what the Findings page shows. left_out counts the open findings the page leaves out " +
				"(informational, compliance checks), which no other figure here includes: info is then 0 although " +
				"informational findings exist.",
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
	res, err := h.listFindingsAsPage(ctx, tenantID, &a)
	if err != nil {
		return nil, err
	}
	res[consoleListField] = consoleList(a)
	return res, nil
}

func (h *MCPHandler) sessionFindingStats(ctx context.Context, tenantID string, _ json.RawMessage) (any, error) {
	a := findingListArgs{State: vulnerability.FindingLensOpen}
	d := applyListDefault(&a, h.includesInformational(ctx, tenantID))
	out, err := h.findingStats(ctx, tenantID, findingListArgs{ExclPractice: a.ExclPractice, Informational: a.Informational})
	if err != nil {
		return nil, err
	}
	out[consoleListField] = consoleList(a)
	return out, h.addLeftOut(ctx, tenantID, a, d, out)
}

// consoleListField carries the query of the console's list for what a tool
// counted, from the tool to the session; the model does not get it.
const consoleListField = "console_list"

// consoleList is that query, "" when the arguments use the search syntax, which
// the list has no parameter for, or a saved view, which may be named.
func consoleList(a findingListArgs) string {
	if strings.TrimSpace(a.Filter) != "" || strings.TrimSpace(a.View) != "" {
		return ""
	}
	a.Page, a.Limit, a.Sort = 0, 0, ""
	q, err := a.values()
	if err != nil {
		return ""
	}
	q.Del(mcpParamPage)
	q.Del(mcpParamPerPage)
	return q.Encode()
}

// PageFilterField reports whether a findings list field may go to the AI
// provider as the page's filter: its value is one of a fixed set, an id, a
// number, a date or yes/no, never text a person typed. A field that only sorts
// has no operator and is no filter.
func PageFilterField(f *filterspec.Field) bool {
	if len(f.Ops) == 0 {
		return false
	}
	switch f.Type {
	case filterspec.TypeEnum, filterspec.TypeID, filterspec.TypeInt, filterspec.TypeNumber, filterspec.TypeBool, filterspec.TypeTime:
		return true
	}
	return false
}

// pageFilter checks the open list's filter with the list's own parser and
// returns it in words for the model.
func pageFilter(query string) (string, error) {
	q, err := url.ParseQuery(query)
	if err != nil {
		return "", &filterspec.Error{Details: []filterspec.Detail{{Param: "filter", Reason: "is not a query string"}}}
	}
	spec, err := filterspec.ParseValues(q, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict, NoAliases: true})
	if err != nil {
		return "", err
	}
	if spec.Q != "" {
		return "", &filterspec.Error{Details: []filterspec.Detail{{Param: "q", Reason: "is text and is not used as the page's filter"}}}
	}
	for _, l := range spec.Leaves() {
		if f, ok := vulnerability.FindingFields.Field(l.Field); !ok || !PageFilterField(f) {
			return "", &filterspec.Error{Details: []filterspec.Detail{{Param: l.Field, Reason: "holds text and is not used as the page's filter"}}}
		}
	}
	parts := make([]string, 0, len(q))
	for k, v := range q {
		if _, sorting := map[string]bool{argSort: true, mcpParamPage: true, mcpParamPerPage: true}[k]; !sorting {
			parts = append(parts, k+"="+strings.Join(v, ","))
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "; "), nil
}

// addLeftOut counts what the default left out: the same read, as the same
// person, with the one condition turned around. A count that stopped at
// 10,000 is named in left_out_capped.
func (h *MCPHandler) addLeftOut(ctx context.Context, tenantID string, a findingListArgs, d findingListDefault, out map[string]any) error {
	left := map[string]int64{}
	var capped []string
	count := func(kind string, b findingListArgs) error {
		b.Page, b.Limit = 1, 1
		res, _, err := h.queryFindings(ctx, tenantID, b)
		if err != nil {
			return err
		}
		left[kind] = res.Total
		if res.TotalCapped {
			capped = append(capped, kind)
		}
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
	if len(capped) > 0 {
		out["left_out_capped"] = capped
	}
	return nil
}
