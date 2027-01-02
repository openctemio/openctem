package handler

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ = registerMCPArea(mcpArea{
	twins: map[string]mcpTwin{
		"list_vulnerabilities": {routes: []string{"GET /api/v1/vulnerability-exposures"}, partial: []string{pVulns}},
		"get_vulnerability": {routes: []string{"GET /api/v1/vulnerability-exposures/{vuln_id}", "GET /api/v1/vulnerability-exposures/{vuln_id}/assets",
			"GET /api/v1/vulnerabilities/cve/{cveId}"}, partial: []string{pVulns}},
		"list_threats": {routes: []string{"GET /api/v1/emerging-threats"}},
		"get_threat":   {routes: []string{"GET /api/v1/emerging-threats/{id}"}},
		"list_indicators": {routes: []string{"GET /api/v1/iocs", "GET /api/v1/iocs/matches", "GET /api/v1/iocs/{id}",
			"GET /api/v1/iocs/{id}/matches"}},
		"list_threat_actors": {routes: []string{"GET /api/v1/threat-actors", "GET /api/v1/threat-actors/{id}"}},
		"search_knowledge":   {routes: []string{"GET /api/v1/ai/knowledge/sources", "GET /api/v1/ai/knowledge/sources/{id}"}},
		"get_program_figures": {routes: []string{"GET /api/v1/dashboard/executive-summary", "GET /api/v1/dashboard/mttr-analytics",
			"GET /api/v1/dashboard/velocity", "GET /api/v1/dashboard/risk-trend", "GET /api/v1/dashboard/process-metrics",
			"GET /api/v1/dashboard/program-metrics", "GET /api/v1/dashboard/data-quality"}},
		"get_ai_answer":        {routes: []string{"GET /api/v1/findings/{id}/ai-triage"}},
		"list_ai_questions":    {routes: []string{"GET /api/v1/findings/ai-triage/requests"}},
		"list_leaked_accounts": {routes: []string{"GET /api/v1/credentials/identities", "GET /api/v1/credentials/stats"}},
	},
	args: map[string]any{
		"list_vulnerabilities": cveListArgs{}, "get_vulnerability": vulnerabilityArgs{}, "list_threats": threatListArgs{},
		"list_indicators": indicatorArgs{}, "list_threat_actors": actorArgs{}, "search_knowledge": knowledgeArgs{},
		"get_program_figures": figureArgs{}, "list_ai_questions": aiQuestionArgs{}, "list_leaked_accounts": leakedAccountArgs{},
	},
	questions: []findQuestion{
		{"does CVE-2024-3400 affect us", "get_vulnerability"},
		{"lỗ hổng này có ảnh hưởng đến mình không", "get_vulnerability"},
		{"which vulnerabilities have a patch we have not installed", "list_vulnerabilities"},
		{"danh sách lỗ hổng quá hạn chưa vá", "list_vulnerabilities"},
		{"what new threats are there today", "list_threats"},
		{"có mối đe dọa mới nào không", "list_threats"},
		{"what should we do about this threat", "get_threat"},
		{"cần làm gì với mối đe dọa này", "get_threat"},
		{"did we see this malicious ip", "list_indicators"},
		{"có thấy ip độc hại nào không", "list_indicators"},
		{"which hacker groups attack banks", "list_threat_actors"},
		{"nhóm tấn công nào nhắm vào ngân hàng", "list_threat_actors"},
		{"how do we patch servers here, is there a runbook", "search_knowledge"},
		{"quy trình vá lỗi nội bộ thế nào", "search_knowledge"},
		{"how did the program do this month", "get_program_figures"},
		{"số liệu báo cáo tháng này", "get_program_figures"},
		{"what did the AI say about this finding", "get_ai_answer"},
		{"AI kết luận gì về phát hiện này", "get_ai_answer"},
		{"what did I ask the AI to check", "list_ai_questions"},
		{"tôi đã hỏi AI những câu hỏi nào", "list_ai_questions"},
		{"which accounts leaked their password", "list_leaked_accounts"},
		{"tài khoản nào bị lộ mật khẩu", "list_leaked_accounts"},
	},
	setup: func(h *MCPHandler) {
		h.SetReads(MCPReads{Vulnerabilities: struct{ mcpVulnerabilityReader }{}, Threats: struct{ mcpThreatReader }{},
			Indicators: struct{ mcpIndicatorReader }{}, Matches: struct{ mcpMatchReader }{}, Actors: struct{ mcpActorReader }{},
			Scope: struct{ mcpViewerScope }{}, Knowledge: struct{ mcpKnowledgeReader }{}, Figures: emptyFigures{},
			AIAnswers: struct{ mcpAIAnswerReader }{}, Accounts: struct{ mcpLeakedAccountReader }{}})
	},
})

const pVulns = "findings:vulnerabilities:read"

// A service that is not there has no tool, so nothing is offered that fails.
func TestReadTools_ComeWithTheirService(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	before := len(h.tools)
	h.SetReads(MCPReads{})
	if len(h.tools) != before {
		t.Errorf("%d tools without a service", len(h.tools)-before)
	}
	h.SetReads(MCPReads{Threats: struct{ mcpThreatReader }{}})
	if h.toolNamed("list_threats") != nil {
		t.Error("list_threats is there without the person's data scope")
	}
}

// A long series is cut to its ends and rows spread between them.
func TestSpreadRows(t *testing.T) {
	rows := make([]int, 90)
	for i := range rows {
		rows[i] = i
	}
	got := spreadRows(rows)
	items, _ := got.Items.([]int)
	if len(items) != mcpMaxInsideRows || items[0] != 0 || items[len(items)-1] != 89 || got.Total != 90 || !got.Truncated {
		t.Errorf("%+v", got)
	}
	if got := spreadRows([]int{}); got.Total != 0 || got.Truncated {
		t.Errorf("empty: %+v", got)
	}
}

// The audit entry names a text that went, also a suspicious one, and why one
// did not go; the notes of several findings add up.
func TestDetailsNote_AddText(t *testing.T) {
	n, first, second := &detailsNote{}, shared.NewID(), shared.NewID()
	n.addText(first, "ai_answer", "", true)
	n.addText(second, "ai_answer", "", false)
	n.addText(shared.NewID(), "ai_answer", detailsReasonTooMany, true)
	want := []string{"details_sent", "ai_answer", "details_left_out", "ai_answer:too_many_reads", "details_suspicious", "ai_answer",
		"details_findings", first.String() + "," + second.String()}
	if got := n.pairs(); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	(*detailsNote)(nil).addText(first, "ai_answer", "", false)
}

// emptyFigures is a figure reader with nothing open.
type emptyFigures struct{ mcpFigureReader }

func (emptyFigures) GetOpenFigures(context.Context, shared.ID, []string) (*vulnerability.OpenFigures, error) {
	return &vulnerability.OpenFigures{}, nil
}
