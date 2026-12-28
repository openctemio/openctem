package handler

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The read tools of docs/specs/agent-reads.md: vulnerabilities, threats,
// indicators, knowledge, figures, the internal AI's answers and leaked
// accounts. Each asks the service its page asks, as the person.

// Words these tools share.
const (
	fieldCVE     = "cve"
	fieldItems   = "items"
	fieldLimit   = "limit"
	fieldPage    = "page"
	fieldThreat  = "threat"
	findStandard = "standard"
)

// MCPReads are the services behind them. One that is nil has no tool.
type MCPReads struct {
	Vulnerabilities mcpVulnerabilityReader
	Threats         mcpThreatReader
	Indicators      mcpIndicatorReader
	Matches         mcpMatchReader
	Actors          mcpActorReader
	// Scope is whose assets the caller sees, for the threats and the matches.
	Scope     mcpViewerScope
	Knowledge mcpKnowledgeReader
	Figures   mcpFigureReader
	AIAnswers mcpAIAnswerReader
	Accounts  mcpLeakedAccountReader
}

// mcpViewerScope is the data scope enforcer.
type mcpViewerScope interface {
	Resolve(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error)
	WithFindingViewer(ctx context.Context) context.Context
}

// SetReads switches the read tools on.
func (h *MCPHandler) SetReads(r MCPReads) {
	h.reads = r
	if r.Vulnerabilities != nil {
		h.tools = append(h.tools, h.buildVulnerabilityTools()...)
	}
	if r.Threats != nil && r.Scope != nil {
		h.tools = append(h.tools, h.buildThreatTools()...)
	}
	if r.Indicators != nil && r.Matches != nil && r.Scope != nil {
		h.tools = append(h.tools, h.buildIndicatorTool())
	}
	if r.Actors != nil {
		h.tools = append(h.tools, h.buildActorTool())
	}
	if r.Knowledge != nil {
		h.tools = append(h.tools, h.buildKnowledgeTool())
	}
	if r.Figures != nil {
		h.tools = append(h.tools, h.buildFigureTool())
	}
	if r.AIAnswers != nil {
		h.tools = append(h.tools, h.buildAIAnswerTools()...)
	}
	if r.Accounts != nil {
		h.tools = append(h.tools, h.buildLeakedAccountTool())
	}
}

// mcpMaxInsideRows bounds a list inside an answer, and a page of the lists
// that check every row against the AI limits.
const mcpMaxInsideRows = 25

// insideLimit is the page size of such a list.
func insideLimit(n int) int { return min(clampLimit(n), mcpMaxInsideRows) }

func insideList[T any](rows []T) mcpPartList { return partListOf(rows, mcpMaxInsideRows) }

// calculatedAt marks an answer with the time it was put together.
func calculatedAt(meta map[string]any) {
	meta["calculated_at"] = time.Now().UTC().Truncate(time.Second)
}

// detailsReasonNotSent: the part goes to no connection at all.
const detailsReasonNotSent = "not_sent"

// notSent names what an answer leaves out for every connection.
func notSent(parts ...string) []findingdetails.LeftOut {
	out := make([]findingdetails.LeftOut, len(parts))
	for i, p := range parts {
		out[i] = findingdetails.LeftOut{Part: p, Reason: detailsReasonNotSent}
	}
	return out
}

// mcpSomeLeftOut says that a list had to leave a row out, never how many.
const mcpSomeLeftOut = "some_left_out"

// findingCaller is the person, without the campaigns kept from AI.
func (h *MCPHandler) findingCaller(ctx context.Context, tenantID string) (finding.FilterCaller, error) {
	tlps, err := h.aiAllowedTLPs(ctx, tenantID)
	if err != nil {
		return finding.FilterCaller{}, err
	}
	c := h.filterCaller(ctx, tenantID)
	c.PentestAIAllowTLP = tlps
	return c, nil
}

// readableFindings are those of ids (at most a page of them) that the person
// may open and AI applications may receive.
func (h *MCPHandler) readableFindings(ctx context.Context, tenantID string, ids []string) (map[string]*vulnerability.Finding, error) {
	out := make(map[string]*vulnerability.Finding, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	c, err := h.findingCaller(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	values := make([]any, len(ids))
	for i, id := range ids {
		values[i] = id
	}
	res, err := h.findings.ListFindingsBySpec(ctx, c, &filterspec.Spec{Page: 1, PerPage: len(ids),
		Root: &filterspec.Node{Leaf: &filterspec.Leaf{Field: "id", Op: filterspec.OpIn, Values: values}}})
	if err != nil {
		return nil, err
	}
	for _, f := range res.Data {
		out[f.ID().String()] = f
	}
	return out, nil
}

func mcpTenant(tenantID string) (shared.ID, error) {
	id, err := shared.IDFromString(tenantID)
	if err != nil {
		return id, toolInputError{msgInvalidTenant}
	}
	return id, nil
}

// actingPerson is the person the call is made for; zero when there is none.
func actingPerson(ctx context.Context) shared.ID {
	id, _ := shared.IDFromString(actingUser(ctx))
	return id
}
