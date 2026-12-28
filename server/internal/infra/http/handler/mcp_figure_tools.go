package handler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// mcpFigureReader is what the insight pages read.
type mcpFigureReader interface {
	CoversOrganization(ctx context.Context, tenantID shared.ID) (bool, error)
	GetExecutiveSummary(ctx context.Context, tenantID shared.ID, days int) (*module.ExecutiveSummary, error)
	GetMTTRAnalytics(ctx context.Context, tenantID shared.ID, days int) (*module.MTTRAnalytics, error)
	GetRiskVelocity(ctx context.Context, tenantID shared.ID, weeks int) ([]module.RiskVelocityPoint, error)
	GetRiskTrend(ctx context.Context, tenantID shared.ID, days int) ([]module.RiskTrendPoint, error)
	GetProcessMetrics(ctx context.Context, tenantID shared.ID, days int) (*module.ProcessMetrics, error)
	GetProgramMetrics(ctx context.Context, tenantID shared.ID, days int) (*module.ProgramMetrics, error)
	GetDataQualityScorecard(ctx context.Context, tenantID shared.ID) (*module.DataQualityScorecard, error)
}

// The sections of get_program_figures.
const (
	figuresSummary     = "summary"
	figuresMTTR        = "mttr"
	figuresVelocity    = "velocity"
	figuresTrend       = "trend"
	figuresProcess     = "process"
	figuresProgram     = "program"
	figuresDataQuality = "data_quality"
)

var figureSections = []string{figuresSummary, figuresMTTR, figuresVelocity, figuresTrend, figuresProcess, figuresProgram, figuresDataQuality}

const (
	defaultFigureDays = 30
	maxFigureDays     = 365
)

// Why a section has no figures.
const (
	figuresOrgOnly = "these figures are kept for the whole organization only, and the person sees a part of it"
	figuresFailed  = "these figures could not be read; try again"
)

func (h *MCPHandler) buildFigureTool() mcpTool {
	names, _ := json.Marshal(figureSections)
	return mcpTool{
		Name: "get_program_figures",
		Description: "The figures of the insight pages for the last days: summary (open, fixed, SLA, risk), mttr (time to fix), velocity (new and fixed per week), " +
			"trend, process (approvals, retests, stale assets), program (time to detect, validated fixes, owner acceptance) and data_quality. " +
			"covers says whether they count the organization or only what the person sees. null means not measured, never 0.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"sections":{"type":"array","items":{"type":"string","enum":` + string(names) + `},"description":"default summary"},` +
			`"days":{"type":"integer","minimum":1,"maximum":365,"description":"last days (default 30)"}}}`),
		Class:        aipolicy.ClassInternal,
		RequiredPerm: string(permission.DashboardRead),
		Found:        true,
		Find: []string{"figures", "report", "executive summary", "mttr", "sla", "trend", "risk score", "this month", "data quality",
			"số liệu", "báo cáo", "thời gian xử lý", "xu hướng", "điểm rủi ro", "tháng này", "chất lượng dữ liệu"},
		call: h.toolProgramFigures,
	}
}

// noFigures stands in for a section that has none.
type noFigures struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
}

type figureArgs struct {
	Sections []string `json:"sections"`
	Days     int      `json:"days"`
}

func (h *MCPHandler) toolProgramFigures(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a figureArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Days < 0 || a.Days > maxFigureDays {
		return nil, toolInputError{"days must be between 1 and 365"}
	}
	if a.Days == 0 {
		a.Days = defaultFigureDays
	}
	if len(a.Sections) == 0 {
		a.Sections = []string{figuresSummary}
	}
	for _, s := range a.Sections {
		if !slices.Contains(figureSections, s) {
			return nil, toolInputError{"sections must be of " + strings.Join(figureSections, ", ")}
		}
	}
	tid, err := mcpTenant(tenantID)
	if err != nil {
		return nil, err
	}
	whole, err := h.reads.Figures.CoversOrganization(ctx, tid)
	if err != nil {
		return nil, err
	}
	// One after the other: each is a heavy read.
	figures := map[string]any{}
	for _, s := range figureSections {
		if !slices.Contains(a.Sections, s) {
			continue
		}
		v, err := h.figuresOf(ctx, tid, s, a.Days, whole)
		switch {
		case errors.Is(err, module.ErrAggregateRequired):
			v = noFigures{Reason: figuresOrgOnly}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil:
			h.logger.Error("mcp: program figures", "section", s, "error", logger.SanitizeError(err))
			v = noFigures{Reason: figuresFailed}
		}
		figures[s] = v
	}
	covers := "what_the_person_sees"
	if whole {
		covers = summaryScopeOrganization
	}
	meta := map[string]any{"period_days": a.Days, "covers": covers, fieldLeftOut: notSent("top_risks")}
	calculatedAt(meta)
	pages := map[string]string{}
	for page, path := range map[string]string{"executive": "/insights/executive", "program_health": "/insights/program-health", "data_quality": "/insights/data-quality"} {
		if u := h.consoleURL(path, tenantID); u != "" {
			pages[page] = u
		}
	}
	if len(pages) > 0 {
		meta["console_urls"] = pages
	}
	return untrustedResult(map[string]any{"figures": figures}, meta), nil
}

func (h *MCPHandler) figuresOf(ctx context.Context, tid shared.ID, section string, days int, whole bool) (any, error) {
	r := h.reads.Figures
	switch section {
	case figuresSummary:
		s, err := r.GetExecutiveSummary(ctx, tid, days)
		if err != nil {
			return nil, err
		}
		// The riskiest findings are rows, not figures: list_findings has
		// them, without those of campaigns kept from AI.
		return struct {
			*module.ExecutiveSummary
			TopRisks any `json:"top_risks,omitempty"`
		}{ExecutiveSummary: s}, nil
	case figuresMTTR:
		return r.GetMTTRAnalytics(ctx, tid, days)
	case figuresVelocity:
		p, err := r.GetRiskVelocity(ctx, tid, min((days+6)/7, 52))
		if err != nil {
			return nil, err
		}
		return newestRows(p), nil
	case figuresTrend:
		if !whole {
			return nil, module.ErrAggregateRequired
		}
		p, err := r.GetRiskTrend(ctx, tid, days)
		if err != nil {
			return nil, err
		}
		return spreadRows(p), nil
	case figuresProcess:
		m, err := r.GetProcessMetrics(ctx, tid, days)
		if err != nil {
			return nil, err
		}
		return struct {
			*module.ProcessMetrics
			Approval *float64 `json:"approval_avg_hours"`
			Retest   *float64 `json:"retest_avg_hours"`
		}{ProcessMetrics: m, Approval: measured(m.ApprovalAvgHours, m.ApprovalCount), Retest: measured(m.RetestAvgHours, m.RetestCount)}, nil
	case figuresProgram:
		return r.GetProgramMetrics(ctx, tid, days)
	default:
		q, err := r.GetDataQualityScorecard(ctx, tid)
		if err != nil {
			return nil, err
		}
		return struct {
			*module.DataQualityScorecard
			Ownership *float64 `json:"asset_ownership_pct"`
			Stale     *float64 `json:"stale_asset_pct"`
			LastSeen  *float64 `json:"median_last_seen_age_hours"`
			Evidence  *float64 `json:"finding_evidence_pct"`
			Dedup     *float64 `json:"deduplication_rate"`
		}{DataQualityScorecard: q, Ownership: measured(q.AssetOwnershipPct, q.TotalAssets), Stale: measured(q.StaleAssetPct, q.TotalAssets),
			LastSeen: measured(q.MedianLastSeenAgeHours, q.TotalAssets), Evidence: measured(q.FindingEvidencePct, q.TotalFindings),
			Dedup: measured(q.DeduplicationRate, q.TotalFindings)}, nil
	}
}

// measured is v, or nil when it was taken over nothing.
func measured(v float64, over int) *float64 {
	if over == 0 {
		return nil
	}
	return &v
}

// newestRows bounds a series to its newest rows (oldest first).
func newestRows[T any](rows []T) mcpPartList {
	out := insideList(rows[max(0, len(rows)-mcpMaxInsideRows):])
	out.Total, out.Truncated = int64(len(rows)), len(rows) > mcpMaxInsideRows
	return out
}

// spreadRows bounds a series to rows spread evenly over it, with its first
// and its last.
func spreadRows[T any](rows []T) mcpPartList {
	if len(rows) <= mcpMaxInsideRows {
		return insideList(rows)
	}
	picked := make([]T, mcpMaxInsideRows)
	for i := range picked {
		picked[i] = rows[i*(len(rows)-1)/(mcpMaxInsideRows-1)]
	}
	return mcpPartList{Items: picked, Total: int64(len(rows)), Truncated: true}
}
