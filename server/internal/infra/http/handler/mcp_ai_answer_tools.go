package handler

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// mcpAIAnswerReader reads what the AI of the organization answered.
type mcpAIAnswerReader interface {
	GetLatestTriageByFinding(ctx context.Context, tenantID, findingID string, reader shared.ID) (*aitriage.TriageResultResponse, error)
	OwnQuestions(ctx context.Context, tenantID string, person shared.ID, of aitriagedom.QuestionFilter) ([]aitriage.OwnQuestion, aitriagedom.QuestionCounts, error)
}

func (h *MCPHandler) buildAIAnswerTools() []mcpTool {
	return []mcpTool{
		{
			Name: "get_ai_answer",
			Description: "What the organization's own AI said about a finding: real, likely_false_positive or cannot_tell, the severity it suggests, and where " +
				"the question stands. It is an opinion, not a decision. Its reasons come only where the details of the finding may be sent." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"finding_id":{"type":"string","format":"uuid","description":"finding UUID"}},"required":["finding_id"]}`),
			Class:        aipolicy.ClassInternal,
			RequiredPerm: string(permission.FindingsRead),
			Module:       moduledom.ModuleAITriage,
			Found:        true,
			Find: []string{"ai answer", "ai triage", "ai verdict", "what did the ai say", "false positive",
				"ai trả lời", "ai kết luận", "ai nói gì", "báo động giả"},
			call: h.toolGetAIAnswer,
		},
		{
			Name: "list_ai_questions",
			Description: "The questions about findings the person asked the organization's own AI in the last days, with where each stands. " +
				"Then get_ai_answer for one of them." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"group":{"type":"string","enum":["needs_look","working","finished"]},` +
				`"search":{"type":"string","maxLength":100,"description":"part of the finding's title"},` +
				`"page":{"type":"integer","minimum":1},"limit":{"type":"integer","minimum":1,"maximum":25,"description":"rows per page (default 25)"}}}`),
			Class:        aipolicy.ClassInternal,
			RequiredPerm: string(permission.FindingsRead),
			Module:       moduledom.ModuleAITriage,
			Found:        true,
			Find:         []string{"my ai questions", "ai work", "asked the ai", "what did i ask the ai", "câu hỏi cho ai", "việc ai đang làm", "đã hỏi ai"},
			call:         h.toolListAIQuestions,
		},
	}
}

// mcpAIAnswer is an answer of the AI. The codes, numbers and times always
// come; the words can repeat the evidence and come only with the details.
type mcpAIAnswer struct {
	Status                  string        `json:"status"`
	State                   string        `json:"state,omitempty"`
	NeedsLook               bool          `json:"needs_look,omitempty"`
	Verdict                 string        `json:"verdict,omitempty"`
	Why                     string        `json:"why,omitempty"`
	SuggestedSeverity       string        `json:"suggested_severity,omitempty"`
	RiskScore               float64       `json:"risk_score,omitempty"`
	FalsePositiveLikelihood float64       `json:"false_positive_likelihood,omitempty"`
	SeverityNeedsPerson     []string      `json:"severity_needs_person,omitempty"`
	OlderInformation        bool          `json:"older_information,omitempty"`
	ErrorCode               string        `json:"error_code,omitempty"`
	Model                   string        `json:"model,omitempty"`
	AskedAt                 time.Time     `json:"asked_at"`
	AnsweredAt              *time.Time    `json:"answered_at,omitempty"`
	Waiting                 *mcpAIWaiting `json:"waiting,omitempty"`
	Words                   *mcpAIWords   `json:"words,omitempty"`
	LastAnswer              *mcpAIAnswer  `json:"last_answer,omitempty"`
}

type mcpAIWaiting struct {
	Ahead        *int   `json:"ahead,omitempty"`
	AboutSeconds int    `json:"about_seconds,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// mcpAIWords are what the AI wrote, without its quotes: those are read as
// evidence, with get_finding.
type mcpAIWords struct {
	Summary        string   `json:"summary,omitempty"`
	Reasons        []string `json:"reasons,omitempty"`
	Missing        []string `json:"missing,omitempty"`
	Severity       string   `json:"severity_reason,omitempty"`
	Exploitability string   `json:"exploitability,omitempty"`
	Impact         string   `json:"business_impact,omitempty"`
	FalsePositive  string   `json:"false_positive_reason,omitempty"`
}

func toWaiting(w *aitriage.WaitingRun) *mcpAIWaiting {
	if w == nil {
		return nil
	}
	return &mcpAIWaiting{Ahead: w.Ahead, AboutSeconds: w.AboutSeconds, Reason: w.Reason}
}

// toAIAnswer takes the words through clean; nil leaves them out.
func toAIAnswer(r *aitriage.TriageResultResponse, clean func(string) string) *mcpAIAnswer {
	if r == nil {
		return nil
	}
	out := &mcpAIAnswer{Status: r.Status, State: r.State, NeedsLook: r.NeedsLook, SuggestedSeverity: r.SeverityAssessment, RiskScore: r.RiskScore,
		FalsePositiveLikelihood: r.FalsePositiveLikelihood, SeverityNeedsPerson: r.SeverityNeedsPerson, OlderInformation: r.OlderInformation,
		ErrorCode: r.ErrorCode, Model: r.LLMModel, AskedAt: r.CreatedAt, AnsweredAt: r.CompletedAt, Waiting: toWaiting(r.Waiting),
		LastAnswer: toAIAnswer(r.LastAnswer, clean)}
	if r.Answer != nil {
		out.Verdict, out.Why = r.Answer.Verdict, r.Answer.Why
	}
	if clean == nil {
		return out
	}
	w := &mcpAIWords{Summary: clean(r.Summary), Severity: clean(r.SeverityJustification), Exploitability: clean(r.ExploitabilityDetails),
		Impact: clean(r.BusinessImpact), FalsePositive: clean(r.FalsePositiveReason)}
	if r.Answer != nil {
		for _, x := range r.Answer.Missing {
			w.Missing = append(w.Missing, clean(x))
		}
		for _, x := range r.Answer.Reasons {
			w.Reasons = append(w.Reasons, clean(x.Text))
		}
	}
	out.Words = w
	return out
}

// hasWords: the AI wrote something, in this answer or the last one.
func (a *mcpAIAnswer) hasWords() bool {
	if a == nil {
		return false
	}
	w := a.Words
	return w != nil && strings.Join(append([]string{w.Summary, w.Severity, w.Exploitability, w.Impact, w.FalsePositive},
		append(w.Missing, w.Reasons...)...), "") != "" || a.LastAnswer.hasWords()
}

func (h *MCPHandler) toolGetAIAnswer(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	id, err := uuidArg(raw, aiCheckFindingID)
	if err != nil {
		return nil, err
	}
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, id, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, err
	}
	meta := map[string]any{aiCheckFindingID: id, "has_answer": false}
	calculatedAt(meta)
	if u := h.findingURL(ctx, tenantID, id); u != "" {
		meta["console_url"] = u
	}
	r, err := h.reads.AIAnswers.GetLatestTriageByFinding(ctx, tenantID, id, actingPerson(ctx))
	//errmap:ok no answer yet is an answer here, as on the page
	if errors.Is(err, shared.ErrNotFound) {
		meta["note"] = "there is no answer of the organization's AI for this finding that the person may see"
		return untrustedResult(map[string]any{}, meta), nil
	}
	if err != nil {
		return nil, err
	}
	// SECURITY: the words can repeat what the finding holds, so they follow
	// the rules of its description: the connection, the kind of finding, the
	// limit, and what is taken out.
	refusal := h.detailsRefusal(ctx, f)
	if refusal == "" {
		refusal = string(findingdetails.ProseLeaves(f))
	}
	suspicious := false
	answer := toAIAnswer(r, nil)
	if refusal == "" {
		full := toAIAnswer(r, func(s string) string {
			out, bad := findingdetails.CleanProse(s)
			suspicious = suspicious || bad
			return out
		})
		switch {
		case !full.hasWords():
			refusal = string(findingdetails.ReasonNone) // nothing goes, so nothing is counted
		case h.countDetails(ctx, f.ID()) > 0:
			refusal = detailsReasonTooMany // the verdict still goes, as the facts of a finding do
		default:
			answer = full
		}
	}
	note := detailsNoteFrom(ctx)
	if refusal == "" {
		if suspicious {
			meta["suspicious"] = []string{"ai_answer"}
		}
		if note != nil {
			note.sent, note.findings = []string{"ai_answer"}, []string{f.ID().String()}
		}
	} else {
		meta["words_reason"] = refusal
		if note != nil {
			note.leftOut = []string{"ai_answer:" + refusal}
		}
	}
	meta["has_answer"], meta["words_available"], meta[fieldLeftOut] = true, refusal == "", notSent("quotes", "people")
	return untrustedResult(map[string]any{"answer": answer}, meta), nil
}

type mcpAIQuestion struct {
	FindingID         string        `json:"finding_id"`
	Title             string        `json:"title"`
	Severity          string        `json:"severity"`
	State             string        `json:"state"`
	NeedsLook         bool          `json:"needs_look,omitempty"`
	Verdict           string        `json:"verdict,omitempty"`
	SuggestedSeverity string        `json:"suggested_severity,omitempty"`
	ErrorCode         string        `json:"error_code,omitempty"`
	AskedAt           time.Time     `json:"asked_at"`
	EndedAt           *time.Time    `json:"ended_at,omitempty"`
	Waiting           *mcpAIWaiting `json:"waiting,omitempty"`
	ConsoleURL        string        `json:"console_url,omitempty"`
}

type aiQuestionArgs struct {
	Group  string `json:"group"`
	Search string `json:"search"`
	Page   int    `json:"page"`
	Limit  int    `json:"limit"`
}

func (h *MCPHandler) toolListAIQuestions(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a aiQuestionArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	a.Search = strings.TrimSpace(a.Search)
	if len([]rune(a.Search)) > maxAIQuestionSearch {
		return nil, toolInputError{"search is too long"}
	}
	page, limit := min(max(a.Page, 1), pagination.MaxPage), insideLimit(a.Limit)
	list, _, err := h.reads.AIAnswers.OwnQuestions(ctx, tenantID, actingPerson(ctx),
		aitriagedom.QuestionFilter{Group: a.Group, Search: a.Search, Limit: limit + 1, Offset: (page - 1) * limit})
	if err != nil {
		return nil, err
	}
	meta := map[string]any{fieldPage: page, fieldLimit: limit, "days": aitriagedom.QuestionDays}
	calculatedAt(meta)
	if u := h.consoleURL("/ai-work", tenantID); u != "" {
		meta["console_url"] = u
	}
	list = nextPage(list, page, limit, meta)
	ids := make([]string, len(list))
	for i, q := range list {
		ids[i] = q.Finding.String()
	}
	readable, err := h.readableFindings(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	rows := make([]mcpAIQuestion, 0, len(list))
	for i, q := range list {
		if readable[ids[i]] == nil {
			meta[mcpSomeLeftOut] = true
			continue
		}
		rows = append(rows, mcpAIQuestion{FindingID: ids[i], Title: q.Title, Severity: q.Severity, State: string(q.State), NeedsLook: q.NeedsLook,
			Verdict: q.Verdict, SuggestedSeverity: q.Suggested, ErrorCode: aitriage.PublicFailureCode(q.Failure), AskedAt: q.AskedAt, EndedAt: q.EndedAt,
			Waiting: toWaiting(q.Waiting), ConsoleURL: h.findingURL(ctx, tenantID, ids[i])})
	}
	return untrustedResult(map[string]any{"questions": rows}, meta), nil
}
