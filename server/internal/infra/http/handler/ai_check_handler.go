package handler

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AICheckHandler serves AI checks of many findings
// (docs/specs/ai-check-findings.md).
type AICheckHandler struct {
	checks  *aicheckapp.Checks
	results *aicheckapp.Results
	scope   *datascope.Enforcer
	// findings selects by filter, and reports a dismissal the way
	// the dismissal of several findings does.
	findings *VulnerabilityHandler
	audit    *auditapp.AuditService
	logger   *logger.Logger
}

// NewAICheckHandler returns the handler. With nil services every route says 503.
func NewAICheckHandler(checks *aicheckapp.Checks, results *aicheckapp.Results, scope *datascope.Enforcer, log *logger.Logger) *AICheckHandler {
	return &AICheckHandler{checks: checks, results: results, scope: scope, logger: log}
}

// SetAuditService wires the audit log.
func (h *AICheckHandler) SetAuditService(a *auditapp.AuditService) { h.audit = a }

// SetFindings wires the findings handler.
func (h *AICheckHandler) SetFindings(f *VulnerabilityHandler) { h.findings = f }

// CreateAICheckRequest starts an AI check: findings or a filter, not both.
type CreateAICheckRequest struct {
	FindingIDs []string     `json:"finding_ids,omitempty"`
	Filter     FilterValues `json:"filter,omitempty" swaggertype:"object"`
	// Level: advise (default) only writes answers down; prepare lets people decide groups from them.
	Level string        `json:"level,omitempty" enums:"advise,prepare"`
	Hours *AICheckHours `json:"hours,omitempty"`
	// LimitTokens is the most this check may use. Required.
	LimitTokens int64 `json:"limit_tokens"`
	// Again asks findings that have an answer already.
	Again bool `json:"again,omitempty"`
	// AskWithoutProof asks also about findings of which no code and no output of
	// the scanner is stored. Without it they are left out: the AI could not tell.
	AskWithoutProof bool `json:"ask_without_proof,omitempty"`
}

// AICheckHours are the hours in which a check asks. Both empty: day and night.
type AICheckHours struct {
	From string `json:"from" example:"19:00"`
	To   string `json:"to" example:"07:00"`
	Zone string `json:"zone" example:"Europe/Berlin"`
}

// UpdateAICheckRequest changes a check. What is left out stays.
type UpdateAICheckRequest struct {
	Level       string        `json:"level,omitempty" enums:"advise,prepare"`
	Hours       *AICheckHours `json:"hours,omitempty"`
	LimitTokens *int64        `json:"limit_tokens,omitempty"`
	// AskWithoutProof can change until the check is started; it is prepared again.
	AskWithoutProof *bool `json:"ask_without_proof,omitempty"`
}

// JudgeAICheckRequest is a person's own answer for a finding of the trial.
type JudgeAICheckRequest struct {
	Judgement string `json:"judgement" enums:"real,likely_false_positive,cannot_tell"`
}

// RunAICheckRequest names the kinds of findings the rest is started for.
type RunAICheckRequest struct {
	Kinds []string `json:"kinds"`
}

// DecideAICheckRequest decides a group, one reason of it, or one finding.
type DecideAICheckRequest struct {
	Choice        string `json:"choice" enums:"real,false_positive"`
	Reason        string `json:"reason,omitempty"`
	FindingID     string `json:"finding_id,omitempty"`
	Note          string `json:"note,omitempty"`
	ClosureReason string `json:"closure_reason,omitempty"`
	// Token of the preview; the decision holds for exactly those findings.
	Token string `json:"token,omitempty"`
}

// AICheckCreated is a new check.
type AICheckCreated struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// NotFound counts findings that do not exist or that you may not open.
	NotFound int `json:"not_found"`
}

// AICheckItem is a check in the list.
type AICheckItem struct {
	ID        string     `json:"id"`
	State     string     `json:"state"`
	Held      string     `json:"held,omitempty"`
	StartedBy string     `json:"started_by,omitempty"`
	Name      string     `json:"started_by_name,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// AICheckView is a check with the numbers of the findings the reader may open.
type AICheckView struct {
	ID        string     `json:"id"`
	State     string     `json:"state"`
	Held      string     `json:"held,omitempty"`
	HeldSince *time.Time `json:"held_since,omitempty"`
	// TriesAgainAt is given while it stands still for model_away or provider: when
	// it asks the model again by itself. A person can also continue it.
	TriesAgainAt    *time.Time    `json:"tries_again_at,omitempty"`
	Slow            bool          `json:"slow"`
	Level           string        `json:"level"`
	AskWithoutProof bool          `json:"ask_without_proof"`
	Hours           *AICheckHours `json:"hours,omitempty"`
	Kinds           []string      `json:"kinds"`
	StartedBy       string        `json:"started_by,omitempty"`
	RunsFor         string        `json:"runs_for,omitempty"`
	Model           string        `json:"model,omitempty"`
	LimitTokens     int64         `json:"limit_tokens"`
	UsedTokens      int64         `json:"used_tokens"`
	TrialLeft       int           `json:"trial_left"`
	Counts          AICheckCounts `json:"counts"`
	// StartedByName and RunsForName are empty when the person is gone.
	StartedByName string `json:"started_by_name,omitempty"`
	RunsForName   string `json:"runs_for_name,omitempty"`
	// Position in line, 1 = the next one.
	Position int `json:"position,omitempty"`
	// Actions are what you can do now. start is listed before a limit is set.
	Actions []string `json:"actions" enums:"start,run,enlarge,suspend,reactivate,cancel,claim,change,judge,decide"`
	// Estimate is about what the check will still take, once it is prepared.
	Estimate *AICheckEstimate `json:"estimate,omitempty"`
	// Time is the working time left; hours of the day are not counted in.
	Time AICheckTime `json:"time"`
	// PerMinute is how many answers a minute of work gave in the last hour. Absent:
	// not measured, or nothing is asked now.
	PerMinute    int        `json:"per_minute,omitempty"`
	LastAnswerAt *time.Time `json:"last_answer_at,omitempty"`
	// HoursOpenAt is when it asks again while it waits for its hours.
	HoursOpenAt *time.Time `json:"hours_open_at,omitempty"`
	// Now names at most 8 findings you may open that are at the model.
	Now []AICheckNow `json:"now,omitempty"`
	// OneByOne is how many findings wait that you dismiss one by one.
	OneByOne int `json:"one_by_one_waiting"`
	// LookedAt is given once the rest runs.
	LookedAt []AICheckLooked `json:"looked_at,omitempty"`
}

// AICheckEstimate is what a check will still take.
type AICheckEstimate struct {
	Questions int   `json:"questions"`
	Tokens    int64 `json:"tokens"`
	// Measured: from what the questions so far took; else calculated before.
	Measured bool `json:"measured"`
	// BudgetLeft of the month, up to where questions are refused; empty without a
	// limit.
	BudgetLeft *int64 `json:"budget_left,omitempty"`
	// BudgetShort is how many tokens the month lacks for the check. 0: enough.
	// A platform administrator can raise the month's budget; without that the check
	// stands still until BudgetRenewsAt.
	BudgetShort    int64      `json:"budget_short"`
	BudgetRaisedBy string     `json:"budget_raised_by,omitempty" enums:"platform_administrator"`
	BudgetRenewsAt *time.Time `json:"budget_renews_at,omitempty"`
	// BudgetOwn: budget_left is what is left of the stop the organization set
	// for its own AI key.
	BudgetOwn bool `json:"budget_own,omitempty"`
	// LimitShort is how many the check's own limit lacks; the person raises it.
	LimitShort int64 `json:"limit_short"`
	Fits       bool  `json:"fits"`
	// NoFalsePositive counts findings the AI can only call Real or Cannot tell, by
	// kind and reason.
	NoFalsePositive []AICheckNoFalsePositive `json:"no_false_positive"`
}

// AICheckNoFalsePositive is why findings of a kind cannot end as a likely false
// positive: evidence_off (the connection gets no evidence of the scanner),
// data_level (the data level of AI triage holds it back), not_recorded (the
// scanner recorded none), too_few_lines (the code around the line is not stored), never (a leaked secret, what a person wrote, a text
// with orders), value_hidden (it is about a password, key or token whose value
// is hidden: the AI is not asked, a person looks). The first two are settings of AI triage.
type AICheckNoFalsePositive struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason" enums:"evidence_off,data_level,not_recorded,too_few_lines,never,value_hidden"`
	// Findings of the Of that are still to be asked.
	Findings int `json:"findings"`
	Of       int `json:"of"`
}

// AICheckTime is what the check still takes, as measured. Both are null while it
// stands still and while too little was measured.
type AICheckTime struct {
	SecondsLeft *int64  `json:"seconds_left"`
	Basis       *string `json:"basis" enums:"last_hour,trial,earlier_check"`
}

// AICheckSingle is a finding that is dismissed by itself.
type AICheckSingle struct {
	AICheckGroupFinding
	Group  string `json:"group"`
	Answer string `json:"answer"`
}

// AICheckSingles is a page of them.
type AICheckSingles struct {
	Items   []AICheckSingle `json:"items"`
	Total   int             `json:"total"`
	Page    int             `json:"page"`
	PerPage int             `json:"per_page"`
}

// AICheckLooked is what people made of the likely false positives of one kind.
type AICheckLooked struct {
	Kind           string `json:"kind"`
	FalsePositives int    `json:"false_positives"`
	LookedAt       int    `json:"looked_at"`
	Overturned     int    `json:"overturned"`
	// Confirmed are false positives by a person's decision.
	Confirmed int `json:"confirmed"`
}

// EnlargeAICheckRequest names the kind the trial says too little about.
type EnlargeAICheckRequest struct {
	Kind string `json:"kind"`
}

// AICheckCounts are numbers of findings.
type AICheckCounts struct {
	Total    int `json:"total"`
	Answered int `json:"answered"`
	Failed   int `json:"failed"`
	InQueue  int `json:"in_queue"`
	// Of those in the queue, Asking are at the model and InLine wait for their turn.
	Asking  int            `json:"asking"`
	InLine  int            `json:"in_line"`
	Waiting int            `json:"waiting"`
	LeftOut int            `json:"left_out"`
	Reasons map[string]int `json:"left_out_reasons"`
	// Failures say why the failed ones got no answer.
	Failures map[string]int `json:"failed_reasons"`
	// Verdicts leave out the answers that are held back.
	Verdicts map[string]int `json:"verdicts"`
	// HeldBack are answered findings whose answer is shown when the finding of the
	// trial with the same question is judged.
	HeldBack int `json:"held_back"`
	// ValueHidden counts findings the AI is not asked about because a password, key
	// or token is hidden. It stays the same from the preparation to the end.
	ValueHidden int `json:"value_hidden"`
}

// AICheckTrialItem is a finding of the trial.
type AICheckTrialItem struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Exploited bool   `json:"known_exploited"`
	Kind      string `json:"kind"`
	Location  string `json:"location,omitempty"`
	Ready     bool   `json:"ready"`
	Judgement string `json:"judgement,omitempty"`
	// Answer is the AI's, shown once you have judged.
	Answer string `json:"answer,omitempty"`
}

// AICheckAnswer is what the AI says of a finding.
type AICheckAnswer struct {
	AIGenerated bool             `json:"ai_generated"`
	Verdict     string           `json:"verdict"`
	Why         string           `json:"why,omitempty"`
	Reasons     []aicheck.Reason `json:"reasons,omitempty"`
	Missing     []string         `json:"missing,omitempty"`
	// Cut names what was too long, so that only the matching part was sent.
	Cut    []string   `json:"cut,omitempty"`
	Second string     `json:"second,omitempty"`
	Model  string     `json:"model,omitempty"`
	At     *time.Time `json:"at,omitempty"`
	// Together is how many findings got this one answer.
	Together int `json:"together,omitempty"`
	// Changed: the finding is not what it was, so the answer no longer holds.
	Changed bool `json:"changed,omitempty"`
}

// AICheckAtIt says where AI checks of many findings stand with a finding.
type AICheckAtIt struct {
	// AtIt: it is asked about now, at the model or in line there.
	AtIt  bool       `json:"at_it"`
	Since *time.Time `json:"since,omitempty"`
	// State is absent when no check is to ask about it.
	State string `json:"state,omitempty" enums:"waiting,working,on_hold"`
	// Reason is why it is on hold.
	Reason string `json:"reason,omitempty"`
	// CheckID is given to who may open that check.
	CheckID string `json:"check_id,omitempty"`
}

// AICheckNow is a finding that is at the model now.
type AICheckNow struct {
	FindingID string    `json:"finding_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Location  string    `json:"location,omitempty"`
	Since     time.Time `json:"since"`
}

// AICheckKind compares you with the AI for one kind of finding.
type AICheckKind struct {
	Kind   string `json:"kind"`
	Judged int    `json:"judged"`
	// Compared are those the AI called real or likely false positive; Agree is of
	// them. CannotTell are the others.
	Compared       int    `json:"compared"`
	Agree          int    `json:"agree"`
	CannotTell     int    `json:"cannot_tell"`
	FalsePositives int    `json:"false_positives"`
	ButReal        int    `json:"but_real"`
	Says           string `json:"says" enums:"good,bad,too_little,none_false"`
	// Left is how many findings of the kind are still to be asked.
	Left int `json:"left"`
}

// AICheckSummary is the result of the trial.
type AICheckSummary struct {
	Kinds            []AICheckKind `json:"kinds"`
	MostlyCannotTell bool          `json:"mostly_cannot_tell"`
}

// AICheckSeen is a person at a group.
type AICheckSeen struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// AICheckGroup is findings of one check of a tool with one answer.
type AICheckGroup struct {
	Key         string         `json:"key"`
	AIGenerated bool           `json:"ai_generated"`
	Tool        string         `json:"tool"`
	CheckName   string         `json:"check_name"`
	Parameter   string         `json:"parameter,omitempty"`
	Verdict     string         `json:"verdict"`
	Why         string         `json:"why,omitempty"`
	Findings    int            `json:"findings"`
	Waiting     int            `json:"waiting"`
	Answers     int            `json:"answers"`
	Severities  map[string]int `json:"severities"`
	Exploited   int            `json:"known_exploited"`
	Others      map[string]int `json:"other_answers"`
	SeenBy      *AICheckSeen   `json:"seen_by,omitempty"`
	DecidedBy   *AICheckSeen   `json:"decided_by,omitempty"`
}

// AICheckGroupFinding is a finding of a group.
type AICheckGroupFinding struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title"`
	Location  string `json:"location,omitempty"`
	Reason    string `json:"reason"`
	Quote     string `json:"quote,omitempty"`
	Severity  string `json:"severity"`
	Exploited bool   `json:"known_exploited"`
	Waiting   bool   `json:"waiting"`
	Opened    bool   `json:"opened"`
}

// AICheckGroupView is a group, its findings and the ones to open first.
type AICheckGroupView struct {
	AICheckGroup
	Items     []AICheckGroupFinding `json:"items"`
	Total     int                   `json:"total"`
	Page      int                   `json:"page"`
	PerPage   int                   `json:"per_page"`
	Sample    []AICheckGroupFinding `json:"sample"`
	PerReason bool                  `json:"per_reason"`
	// Reasons of the whole group, the most frequent first.
	Reasons []AICheckReason `json:"reasons"`
}

// AICheckReason is one reason of a group, with a quote of one of its findings.
type AICheckReason struct {
	Key      string `json:"key"`
	Quote    string `json:"quote,omitempty"`
	Findings int    `json:"findings"`
	Waiting  int    `json:"waiting"`
}

// AICheckPreview is what a decision would do.
type AICheckPreview struct {
	Token          string `json:"token,omitempty"`
	DecideNow      int    `json:"decide_now"`
	ToApproval     int    `json:"to_approval"`
	NotAllowed     int    `json:"not_allowed"`
	Changed        int    `json:"changed"`
	OneByOne       int    `json:"one_by_one"`
	Remaining      int    `json:"remaining"`
	StepUpRequired bool   `json:"step_up_required"`
	NoteMinLength  int    `json:"note_min_length"`
}

// AICheckDecision is what came of a decision.
type AICheckDecision struct {
	Choice string `json:"choice"`
	// Counts by outcome: done, approval, or why a finding was skipped.
	Counts map[string]int `json:"counts"`
	// BulkID undoes a dismissal: /findings/bulk-dismissals/{id}/reopen.
	BulkID string `json:"bulk_id,omitempty"`
}

const maxAICheckBody = 2 << 20

// caller builds who asks. A program (an API key or an agent) may read what its
// person may, never as an administrator.
func (h *AICheckHandler) caller(w http.ResponseWriter, r *http.Request) (context.Context, aicheckapp.Caller, bool) {
	ctx := r.Context()
	if h.checks == nil || h.results == nil {
		apierror.ServiceUnavailable("AI is not available").WriteJSON(w)
		return ctx, aicheckapp.Caller{}, false
	}
	tenant, terr := shared.IDFromString(middleware.GetTenantID(ctx))
	person, perr := shared.IDFromString(middleware.GetUserID(ctx))
	if terr != nil || perr != nil {
		apierror.Forbidden("An AI check needs a signed-in user").WriteJSON(w)
		return ctx, aicheckapp.Caller{}, false
	}
	scope, err := h.scope.ResolveStrict(ctx, tenant)
	if err != nil {
		h.fail(w, err)
		return ctx, aicheckapp.Caller{}, false
	}
	program := middleware.IsDelegatedCredential(ctx)
	has := func(p permission.Permission) bool { return middleware.HasPermission(ctx, p.String()) }
	return h.scope.WithFindingViewer(ctx), aicheckapp.Caller{
		Tenant: tenant, Person: person, Admin: middleware.IsAdmin(ctx) && !program, Scope: scope,
		CanApprove: requesterMayDecideAlone(ctx), ByAutomation: program, Audit: configAuditContext(r),
		StatusAllowed: has(permission.FindingsStatus), Verifies: has(permission.FindingsVerify), AppliesFixes: has(permission.FindingsFixApply),
		MayAsk:    has(permission.FindingsWrite) && has(permission.FindingsBulkUpdate) && has(permission.AITriageTrigger),
		MayDecide: has(permission.FindingsBulkUpdate) && (has(permission.FindingsWrite) || has(permission.FindingsStatus)),
	}, true
}

// workOf names the large work that has a finding, for who may open it; "" for
// everybody else.
func (h *AICheckHandler) workOf(r *http.Request, finding string) string {
	if !middleware.HasPermission(r.Context(), permission.AITriageRead.String()) {
		return ""
	}
	if in := h.InWork(r, finding); in != nil {
		return in.CheckID
	}
	return ""
}

// person is caller for what only a person does.
func (h *AICheckHandler) person(w http.ResponseWriter, r *http.Request) (context.Context, aicheckapp.Caller, bool) {
	if middleware.IsDelegatedCredential(r.Context()) {
		apierror.Forbidden("Only a signed-in person can do this").WriteJSON(w)
		return r.Context(), aicheckapp.Caller{}, false
	}
	return h.caller(w, r)
}

func aiCheckID(w http.ResponseWriter, r *http.Request, param string) (shared.ID, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, param))
	if err != nil {
		apierror.NotFound("AI check").WriteJSON(w)
	}
	return id, err == nil
}

func readAICheckBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAICheckBody))
	if err != nil {
		apierror.BadRequest("Request body is too large or unreadable").WriteJSON(w)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apierror.BadRequest("Invalid request body: unknown field, or a value of the wrong type").WriteJSON(w)
		return false
	}
	return true
}

// fail answers an error with a fixed text of its own.
func (h *AICheckHandler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, aicheck.ErrNotOpened):
		apierror.Conflict("Open every finding of the sample first").WriteJSON(w)
	case errors.Is(err, aicheck.ErrPerReason):
		apierror.Conflict("Decide this group for one reason at a time").WriteJSON(w)
	case errors.Is(err, aicheck.ErrSetChanged):
		apierror.FromCode(apierror.CodeSelectionChanged).WriteJSON(w)
	case errors.Is(err, aicheck.ErrAdviseOnly):
		apierror.Conflict("This check only gives advice. Change its level to decide groups").WriteJSON(w)
	case errors.Is(err, vulnerability.ErrExportInProgress):
		apierror.TooManyRequests("An export is already running for you; wait for it to finish").WriteJSON(w)
	case errors.Is(err, aicheck.ErrNoLimit):
		apierror.Conflict("Set the limit of tokens first").WriteJSON(w)
	case errors.Is(err, aicheck.ErrTrialOpen):
		apierror.Conflict("Judge every finding of the trial first").WriteJSON(w)
	case errors.Is(err, aicheck.ErrPreparedAnew):
		apierror.FromCode(apierror.CodeAICheckSettingsChanged).WriteJSON(w)
	case errors.Is(err, aicheck.ErrNotAvailable):
		apierror.FromCode(apierror.CodeAICheckNotAvailable).WriteJSON(w)
	case errors.Is(err, aicheck.ErrNotNow):
		apierror.Conflict("The check is not at this step").WriteJSON(w)
	case errors.Is(err, aicheck.ErrNotFromThis):
		apierror.BadRequest("This group cannot be decided this way").WriteJSON(w)
	case errors.Is(err, aicheckapp.ErrKindNotGood):
		apierror.BadRequest("The trial does not allow one of these kinds of findings").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound): //errmap:ok a fixed sentence about a check; the generic one would name the finding
		apierror.NotFound("AI check").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden): //errmap:ok a fixed sentence about a check; the generic one would name the finding
		apierror.Forbidden("You do not have permission to do this").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict): //errmap:ok a fixed sentence about a check; the generic one would name the finding
		apierror.Conflict("This was done already").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation): //errmap:ok a fixed sentence about a check; the generic one would name the finding
		apierror.BadRequest("Invalid request").WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}

func (h *AICheckHandler) record(r *http.Request, action auditdom.Action, check shared.ID, meta map[string]any) {
	e := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeAITriage, check.String())
	for k, v := range meta {
		e = e.WithMetadata(k, v)
	}
	// The act outlives a client that leaves; so does its record.
	recordConfigAudit(context.WithoutCancel(r.Context()), h.audit, h.logger, configAuditContext(r), e)
}

func (x *AICheckHours) parse() (aicheck.Hours, bool) {
	if x == nil || *x == (AICheckHours{}) {
		return aicheck.Hours{}, true
	}
	from, ferr := time.Parse("15:04", x.From)
	to, terr := time.Parse("15:04", x.To)
	zone, zerr := time.LoadLocation(x.Zone)
	if ferr != nil || terr != nil || zerr != nil || x.Zone == "" || x.Zone == "Local" {
		return aicheck.Hours{}, false
	}
	out := aicheck.Hours{From: from.Hour()*60 + from.Minute(), To: to.Hour()*60 + to.Minute(), Zone: zone}
	return out, out.Valid() == nil
}

func aiCheckHours(x aicheck.Hours) *AICheckHours {
	if x == (aicheck.Hours{}) || x.Zone == nil {
		return nil
	}
	at := func(m int) string { return time.Date(2000, 1, 1, 0, m, 0, 0, time.UTC).Format("15:04") }
	return &AICheckHours{From: at(x.From), To: at(x.To), Zone: x.Zone.String()}
}

const (
	aiCheckPrepare   = "prepare"
	aiCheckFindingID = "finding_id"
)

// aiCheckLevel reads a level; empty is nil.
func aiCheckLevel(s string) (prepare *bool, ok bool) {
	switch s {
	case "":
		return nil, true
	case "advise", aiCheckPrepare:
		p := s == aiCheckPrepare
		return &p, true
	}
	return nil, false
}

// Create handles POST /api/v1/findings/ai-checks
// @Summary      Start an AI check of many findings
// @Description  Stores the chosen findings (ids, or the findings a filter gives now; at most 20,000) and prepares them.
// @Description  Nothing is sent to the model before the check is started. A person's session only.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body  CreateAICheckRequest  true  "Findings, level, hours and limit"
// @Success      202  {object}  AICheckCreated
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks [post]
func (h *AICheckHandler) Create(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	var req CreateAICheckRequest
	if !readAICheckBody(w, r, &req) {
		return
	}
	prepare, okLevel := aiCheckLevel(req.Level)
	hours, okHours := req.Hours.parse()
	switch {
	case !okLevel:
		apierror.BadRequest("level is advise or prepare").WriteJSON(w)
		return
	case !okHours:
		apierror.BadRequest("hours need from and to as HH:MM, and a time zone").WriteJSON(w)
		return
	case req.LimitTokens < 0:
		apierror.BadRequest("limit_tokens is 0 (set it before you start) or more").WriteJSON(w)
		return
	case (req.Filter != nil) == (len(req.FindingIDs) > 0), req.Filter != nil && h.findings == nil:
		apierror.BadRequest("Send finding_ids or filter, not both").WriteJSON(w)
		return
	case !requestIDs(w, "finding_ids", &req.FindingIDs, aicheck.MaxFindings):
		return
	}
	var findings []shared.ID
	if req.Filter != nil {
		if findings, ok = h.findings.selectFindings(w, r, req.Filter, aicheck.MaxFindings, "POST /findings/ai-checks"); !ok {
			return
		}
	} else {
		for _, s := range req.FindingIDs {
			id, err := shared.IDFromString(s)
			if err != nil {
				apierror.BadRequest("finding_ids must be finding ids").WriteJSON(w)
				return
			}
			findings = append(findings, id)
		}
	}
	id, notFound, err := h.checks.Create(ctx, c, aicheck.New{Prepare: prepare != nil && *prepare, Again: req.Again, WithoutProof: req.AskWithoutProof, LimitTokens: req.LimitTokens, Hours: hours}, findings)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.record(r, auditdom.ActionAICheckCreated, id, map[string]any{assetSecFindings: len(findings) - notFound, "limit_tokens": req.LimitTokens})
	writeJSON(w, http.StatusAccepted, AICheckCreated{ID: id.String(), State: string(aicheck.StatePreparing), NotFound: notFound})
}

// List handles GET /api/v1/findings/ai-checks
// @Summary      List AI checks
// @Description  Your own checks; for owners and administrators all of the organization.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        page      query  int  false  "Page number"  default(1)
// @Param        per_page  query  int  false  "Items per page"  default(20)
// @Success      200  {object}  ListResponse[AICheckItem]
// @Router       /findings/ai-checks [get]
func (h *AICheckHandler) List(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	p, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	list, total, err := h.checks.List(ctx, c, p.PerPage, p.Offset())
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]AICheckItem, len(list))
	for i, l := range list {
		out[i] = AICheckItem{ID: l.ID.String(), State: string(l.State), Held: string(l.Held), StartedBy: optionalID(l.StartedBy), Name: l.Name, CreatedAt: l.Created, EndedAt: l.Ended}
	}
	writeJSONOK(w, ListResponse[AICheckItem]{Data: out, Total: int64(total), Page: p.Page, PerPage: p.PerPage, TotalPages: (total + p.PerPage - 1) / p.PerPage})
}

func optionalID(id shared.ID) string {
	if id.IsZero() {
		return ""
	}
	return id.String()
}

// AtIt handles GET /api/v1/findings/{id}/ai-check
// @Summary      Where AI checks stand with a finding
// @Description  Whether an AI check is to ask about the finding or is asking. It is held for nobody: a person can decide it at any time.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Finding ID"
// @Success      200  {object}  AICheckAtIt
// @Failure      404  {object}  apierror.Error
// @Router       /findings/{id}/ai-check [get]
func (h *AICheckHandler) AtIt(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	at, err := h.checks.AtIt(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSONOK(w, atItView(at))
}

func atItView(at aicheck.At) AICheckAtIt {
	return AICheckAtIt{AtIt: at.Since != nil, Since: at.Since, State: string(at.State), Reason: string(at.Held), CheckID: optionalID(at.Check)}
}

// InWork is what AtIt answers the caller of r about a finding, for the read of
// the finding's AI triage to carry; nil when no work has the finding.
func (h *AICheckHandler) InWork(r *http.Request, finding string) *AICheckAtIt {
	if h == nil || h.checks == nil {
		return nil
	}
	ctx := r.Context()
	tenant, terr := shared.IDFromString(middleware.GetTenantID(ctx))
	person, perr := shared.IDFromString(middleware.GetUserID(ctx))
	id, ferr := shared.IDFromString(finding)
	if terr != nil || perr != nil || ferr != nil {
		return nil
	}
	// SECURITY: the same scope and the same rule for naming the work as AtIt.
	scope, err := h.scope.ResolveStrict(ctx, tenant)
	if err != nil {
		h.logger.Warn("AI triage: the work of a finding not read", "error", err)
		return nil
	}
	at, err := h.checks.AtIt(h.scope.WithFindingViewer(ctx), aicheckapp.Caller{
		Tenant: tenant, Person: person, Scope: scope,
		Admin: middleware.IsAdmin(ctx) && !middleware.IsDelegatedCredential(ctx),
	}, id)
	//errmap:ok not an answer: a finding the caller may not see has no work to name
	if errors.Is(err, shared.ErrNotFound) {
		return nil
	}
	if err != nil {
		h.logger.Warn("AI triage: the work of a finding not read", "error", err)
		return nil
	}
	if at.State == "" {
		return nil
	}
	v := atItView(at)
	return &v
}

// Get handles GET /api/v1/findings/ai-checks/{id}
// @Summary      Get an AI check
// @Description  Where the check is, why it stands still, and numbers of the findings you may open.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckView
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id} [get]
func (h *AICheckHandler) Get(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	s, n, err := h.checks.Get(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	level := "advise"
	if s.Prepare {
		level = aiCheckPrepare
	}
	v := AICheckView{
		ID: id.String(), State: string(s.State), Held: string(s.Held), HeldSince: s.HeldSince, TriesAgainAt: s.NextTry(), Slow: s.Slow, Level: level, Hours: aiCheckHours(s.Hours),
		Kinds: append([]string{}, s.Kinds...), StartedBy: optionalID(s.StartedBy), RunsFor: optionalID(s.Runner), Model: s.Model,
		LimitTokens: s.LimitTokens, UsedTokens: s.UsedTokens, TrialLeft: s.TrialLeft,
		Counts: AICheckCounts{Total: n.Total, Answered: n.Answered, Failed: n.Failed, InQueue: n.InQueue, Asking: n.Asking, InLine: n.InLine, Waiting: n.Waiting, LeftOut: n.LeftOut,
			Reasons: n.Reasons, Failures: n.Failures, Verdicts: verdictCounts(n.Verdicts), HeldBack: n.HeldBack, ValueHidden: n.ValueHidden},
	}
	names, err := h.checks.Names(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	v.StartedByName, v.RunsForName, v.Position = names.StartedBy, names.Runner, names.Position
	pace, err := h.checks.Pace(ctx, c.Tenant, s)
	if err != nil {
		h.fail(w, err)
		return
	}
	if pace.SecondsLeft != nil {
		v.Time = AICheckTime{SecondsLeft: pace.SecondsLeft, Basis: &pace.Basis}
	}
	v.PerMinute, v.LastAnswerAt, v.HoursOpenAt = pace.PerMinute, pace.LastAnswer, pace.HoursOpenAt
	if n.Asking > 0 {
		asked, err := h.checks.AskedNow(ctx, c, id)
		if err != nil {
			h.fail(w, err)
			return
		}
		for _, a := range asked {
			v.Now = append(v.Now, AICheckNow{FindingID: a.Finding.String(), Title: a.Title, Severity: a.Severity, Location: a.Location, Since: a.Since})
		}
	}
	if _, v.OneByOne, err = h.results.OneByOne(ctx, c, id, 0, 0); err != nil {
		h.fail(w, err)
		return
	}
	v.Actions = append([]string{}, aicheckapp.Actions(s, c)...)
	if s.State != aicheck.StatePreparing && s.State != aicheck.StateDone && s.State != aicheck.StateStopped {
		cost, err := h.checks.Cost(ctx, c, id)
		if err != nil {
			h.fail(w, err)
			return
		}
		v.Estimate = &AICheckEstimate{Questions: cost.Questions, Tokens: cost.Tokens, Measured: cost.Measured,
			BudgetShort: cost.BudgetShort, LimitShort: cost.LimitShort, Fits: cost.Fits,
			NoFalsePositive: make([]AICheckNoFalsePositive, 0, len(cost.WithoutGround))}
		for _, k := range cost.WithoutGround {
			v.Estimate.NoFalsePositive = append(v.Estimate.NoFalsePositive, AICheckNoFalsePositive{Kind: k.Kind, Reason: string(k.Why), Findings: k.Findings, Of: k.Of})
		}
		if cost.Month != nil {
			v.Estimate.BudgetLeft = &cost.Month.Left
			v.Estimate.BudgetOwn = cost.Month.Own
			if !cost.Month.RenewsAt.IsZero() {
				v.Estimate.BudgetRenewsAt = &cost.Month.RenewsAt
			}
		}
		// Nobody raises an organization's own stop for it: it changes it itself.
		if cost.BudgetShort > 0 && !v.Estimate.BudgetOwn {
			v.Estimate.BudgetRaisedBy = "platform_administrator"
		}
	}
	if s.State == aicheck.StateRunning || s.State == aicheck.StateDone {
		looked, err := h.checks.LookedAt(ctx, c, id)
		if err != nil {
			h.fail(w, err)
			return
		}
		for _, l := range looked {
			v.LookedAt = append(v.LookedAt, AICheckLooked(l))
		}
	}
	writeJSONOK(w, v)
}

func verdictCounts(in map[aicheck.Verdict]int) map[string]int {
	out := make(map[string]int, len(in))
	for v, n := range in {
		out[string(v)] = n
	}
	return out
}

// act runs a step and answers with the check.
func (h *AICheckHandler) act(w http.ResponseWriter, r *http.Request, action auditdom.Action, step func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (changed bool, meta map[string]any, err error)) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	changed, meta, err := step(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if changed {
		h.record(r, action, id, meta)
	}
	h.Get(w, r)
}

// Update handles PATCH /api/v1/findings/ai-checks/{id}
// @Summary      Change an AI check
// @Description  Its level, its hours, its limit of tokens, or before the start whether findings without code or output are asked too. The person it runs for.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path  string                true  "Check ID"
// @Param        request  body  UpdateAICheckRequest  true  "What to change"
// @Success      200  {object}  AICheckView
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id} [patch]
func (h *AICheckHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req UpdateAICheckRequest
	if !readAICheckBody(w, r, &req) {
		return
	}
	prepare, ok := aiCheckLevel(req.Level)
	if !ok || prepare == nil && req.Hours == nil && req.LimitTokens == nil && req.AskWithoutProof == nil {
		apierror.BadRequest("Send level (advise or prepare), hours, limit_tokens or ask_without_proof").WriteJSON(w)
		return
	}
	set := aicheck.Settings{Prepare: prepare, LimitTokens: req.LimitTokens, WithoutProof: req.AskWithoutProof}
	if req.Hours != nil {
		hours, ok := req.Hours.parse()
		if !ok {
			apierror.BadRequest("hours need from and to as HH:MM, and a time zone").WriteJSON(w)
			return
		}
		set.Hours = &hours
	}
	h.act(w, r, auditdom.ActionAICheckChanged, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		meta := map[string]any{}
		if req.Level != "" {
			meta["level"] = req.Level
		}
		if req.LimitTokens != nil {
			meta["limit_tokens"] = *req.LimitTokens
		}
		if req.AskWithoutProof != nil {
			meta["ask_without_proof"] = *req.AskWithoutProof
		}
		if req.Hours != nil {
			meta["hours"] = strings.TrimSpace(req.Hours.From + " " + req.Hours.To + " " + req.Hours.Zone)
		}
		return true, meta, h.checks.Update(ctx, c, id, set)
	})
}

// Start handles POST /api/v1/findings/ai-checks/{id}/start
// @Summary      Start the trial of an AI check
// @Description  Asks the model about 50 findings. While another check of the organization runs, it waits in line. Set limit_tokens first (PATCH): without one it answers 409.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckView
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/start [post]
func (h *AICheckHandler) Start(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, auditdom.ActionAICheckStarted, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		return true, nil, h.checks.Start(ctx, c, id)
	})
}

// Enlarge handles POST /api/v1/findings/ai-checks/{id}/trial/additions
// @Summary      Enlarge the trial for one kind of finding
// @Description  Asks 10 more findings of the kind. Then the trial waits for you again.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path  string                 true  "Check ID"
// @Param        request  body  EnlargeAICheckRequest  true  "Kind of finding"
// @Success      200  {object}  AICheckView
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/trial/additions [post]
func (h *AICheckHandler) Enlarge(w http.ResponseWriter, r *http.Request) {
	var req EnlargeAICheckRequest
	if !readAICheckBody(w, r, &req) {
		return
	}
	h.act(w, r, auditdom.ActionAICheckChanged, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		return true, map[string]any{"trial_enlarged_for": req.Kind}, h.checks.Enlarge(ctx, c, id, req.Kind)
	})
}

// Run handles POST /api/v1/findings/ai-checks/{id}/run
// @Summary      Run an AI check for the rest
// @Description  After every finding of the trial was judged. Only for the kinds of findings the trial went well for, or said too little about.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path  string             true  "Check ID"
// @Param        request  body  RunAICheckRequest  true  "Kinds of findings"
// @Success      200  {object}  AICheckView
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/run [post]
func (h *AICheckHandler) Run(w http.ResponseWriter, r *http.Request) {
	var req RunAICheckRequest
	if !readAICheckBody(w, r, &req) {
		return
	}
	h.act(w, r, auditdom.ActionAICheckRun, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		return true, map[string]any{"kinds": req.Kinds}, h.checks.Run(ctx, c, id, req.Kinds)
	})
}

// Pause handles POST /api/v1/findings/ai-checks/{id}/suspend
// @Summary      Pause an AI check
// @Description  Nothing new is asked. Can be sent twice. Owners and administrators may pause every check.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckView
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/suspend [post]
func (h *AICheckHandler) Pause(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, auditdom.ActionAICheckPaused, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		changed, err := h.checks.Pause(ctx, c, id)
		return changed, nil, err
	})
}

// Continue handles POST /api/v1/findings/ai-checks/{id}/reactivate
// @Summary      Continue an AI check
// @Description  Goes on where it stood still. After another model or connection that is a new trial.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckView
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/reactivate [post]
func (h *AICheckHandler) Continue(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, auditdom.ActionAICheckContinued, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		changed, err := h.checks.Continue(ctx, c, id)
		return changed, nil, err
	})
}

// Stop handles POST /api/v1/findings/ai-checks/{id}/cancel
// @Summary      Stop an AI check
// @Description  Ends it for good; the answers stay. Can be sent twice. Owners and administrators may stop every check.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckView
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/cancel [post]
func (h *AICheckHandler) Stop(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, auditdom.ActionAICheckStopped, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		changed, err := h.checks.Stop(ctx, c, id)
		return changed, nil, err
	})
}

// Opened handles POST /api/v1/findings/ai-checks/{id}/visits
// @Summary      Note that a person opened an AI check
// @Description  For the page of the check: when a person opens it or acts on it, at most once an hour; not when it reads again by itself. Counts for people who may run the check. After 3 days without one it stands still.
// @Tags         AI Triage
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      204
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/visits [post]
func (h *AICheckHandler) Opened(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	if err := h.checks.Opened(ctx, c, id); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// TakeOver handles POST /api/v1/findings/ai-checks/{id}/claim
// @Summary      Take over an AI check
// @Description  When the person it runs for has lost access, or nobody has opened the check for 3 days. It goes on under your rights. Owners and administrators.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckView
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/claim [post]
func (h *AICheckHandler) TakeOver(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, auditdom.ActionAICheckTakenOver, func(ctx context.Context, c aicheckapp.Caller, id shared.ID) (bool, map[string]any, error) {
		return true, nil, h.checks.TakeOver(ctx, c, id)
	})
}

// Trial handles GET /api/v1/findings/ai-checks/{id}/trial
// @Summary      List the trial of an AI check
// @Description  The findings to judge. The AI's answer to a finding is shown once it was judged.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {array}   AICheckTrialItem
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/trial [get]
func (h *AICheckHandler) Trial(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	list, err := h.checks.Trial(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]AICheckTrialItem, len(list))
	for i, t := range list {
		out[i] = AICheckTrialItem{FindingID: t.Finding.String(), Title: t.Title, Severity: t.Severity, Exploited: t.Exploited, Kind: t.Kind, Location: t.Location,
			Ready: t.Answered, Judgement: string(t.Judged), Answer: string(t.Answer)}
	}
	writeJSONOK(w, out)
}

// Judge handles POST /api/v1/findings/ai-checks/{id}/judgements/{finding_id}
// @Summary      Judge a finding of the trial
// @Description  Your own answer, once. The reply has the AI's.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id         path  string               true  "Check ID"
// @Param        finding_id  path  string               true  "Finding ID"
// @Param        request    body  JudgeAICheckRequest  true  "Your answer"
// @Success      200  {object}  AICheckAnswer
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/judgements/{finding_id} [post]
func (h *AICheckHandler) Judge(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	f, ok := aiCheckID(w, r, aiCheckFindingID)
	if !ok {
		return
	}
	var req JudgeAICheckRequest
	if !readAICheckBody(w, r, &req) {
		return
	}
	d, err := h.checks.Judge(ctx, c, id, f, aicheck.Verdict(req.Judgement))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSONOK(w, AICheckAnswer{AIGenerated: true, Verdict: string(d.Verdict), Why: string(d.Why)})
}

// Summary handles GET /api/v1/findings/ai-checks/{id}/trial/summary
// @Summary      Result of the trial
// @Description  How often you and the AI agree, for each kind of finding. 409 until every finding of the trial was judged.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {object}  AICheckSummary
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/trial/summary [get]
func (h *AICheckHandler) Summary(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	s, err := h.checks.Summary(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	left, err := h.checks.LeftByKind(ctx, c, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AICheckSummary{Kinds: make([]AICheckKind, len(s.Kinds)), MostlyCannotTell: s.MostlyCannotTell}
	for i, k := range s.Kinds {
		out.Kinds[i] = AICheckKind{Kind: k.Kind, Judged: k.Judged, Compared: k.Compared, Agree: k.Agree, CannotTell: k.CannotTell, FalsePositives: k.FalsePositives, ButReal: k.ButReal, Says: string(k.Says), Left: left[k.Kind]}
	}
	writeJSONOK(w, out)
}

func seenView(s *aicheck.Seen) *AICheckSeen {
	if s == nil {
		return nil
	}
	return &AICheckSeen{Name: s.Name, At: s.At}
}

func groupFindingView(f aicheck.GroupFinding) AICheckGroupFinding {
	return AICheckGroupFinding{FindingID: f.Finding.String(), Title: f.Title, Location: f.Location, Reason: f.Reason, Quote: f.Quote, Severity: f.Severity, Exploited: f.Exploited, Waiting: f.Waiting, Opened: f.Opened}
}

func groupView(g aicheck.Group) AICheckGroup {
	return AICheckGroup{Key: g.Key, AIGenerated: true, Tool: g.Tool, CheckName: g.Check, Parameter: g.Parameter, Verdict: string(g.Verdict), Why: string(g.Why),
		Findings: g.Findings, Waiting: g.Waiting, Answers: g.Answers, Severities: g.Severities, Exploited: g.Exploited, Others: verdictCounts(g.Others),
		SeenBy: seenView(g.SeenBy), DecidedBy: seenView(g.DecidedBy)}
}

// AICheckUnanswered is a finding without an answer, for a person to look at.
type AICheckUnanswered struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Exploited bool   `json:"known_exploited"`
	Kind      string `json:"kind"`
	Location  string `json:"location"`
	Outcome   string `json:"outcome" enums:"failed,left_out"`
	// Reason is one of failed_reasons or left_out_reasons.
	Reason string `json:"reason"`
}

// AICheckUnansweredList is a page of them.
type AICheckUnansweredList struct {
	Data    []AICheckUnanswered `json:"data"`
	Total   int                 `json:"total"`
	Page    int                 `json:"page"`
	PerPage int                 `json:"per_page"`
}

// Unanswered handles GET /api/v1/findings/ai-checks/{id}/unanswered
// @Summary      List the findings of an AI check without an answer
// @Description  Those that failed or were left out, with the reason. Known exploited and serious ones come first. Findings you may not open are not in it.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id        path   string  true   "Check ID"
// @Param        reason    query  string  false  "One of failed_reasons or left_out_reasons"
// @Param        page      query  int     false  "Page number"  default(1)
// @Param        per_page  query  int     false  "Items per page"  default(20)
// @Success      200  {object}  AICheckUnansweredList
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/unanswered [get]
func (h *AICheckHandler) Unanswered(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	p, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	list, total, err := h.checks.Unanswered(ctx, c, id, r.URL.Query().Get("reason"), p.PerPage, p.Offset())
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AICheckUnansweredList{Total: total, Page: p.Page, PerPage: p.PerPage, Data: make([]AICheckUnanswered, len(list))}
	for i, u := range list {
		outcome := "left_out"
		if u.Failed {
			outcome = "failed" //nolint:goconst // a word of the API
		}
		out.Data[i] = AICheckUnanswered{FindingID: u.Finding.String(), Title: u.Title, Severity: u.Severity, Exploited: u.Exploited,
			Kind: u.Kind, Location: u.Location, Outcome: outcome, Reason: u.Reason}
	}
	writeJSONOK(w, out)
}

// Groups handles GET /api/v1/findings/ai-checks/{id}/answer-groups
// @Summary      List the results of an AI check in groups
// @Description  The same check of a tool, the same answer and the same weak parameter. Waiting and serious groups come first.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id        path   string  true   "Check ID"
// @Param        verdict   query  string  false  "real, likely_false_positive or cannot_tell"
// @Param        why       query  string  false  "Only cannot_tell for this reason, such as value_hidden: the AI was not asked, a person looks"
// @Param        page      query  int     false  "Page number"  default(1)
// @Param        per_page  query  int     false  "Items per page"  default(20)
// @Success      200  {object}  AICheckGroupList
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/answer-groups [get]
func (h *AICheckHandler) Groups(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	p, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	v := aicheck.Verdict(r.URL.Query().Get("verdict"))
	switch v {
	case "", aicheck.Real, aicheck.LikelyFalsePositive, aicheck.CannotTell:
	default:
		apierror.BadRequest("verdict is real, likely_false_positive or cannot_tell").WriteJSON(w)
		return
	}
	why := aicheck.Why(r.URL.Query().Get("why"))
	if why != "" && !why.Valid() {
		apierror.BadRequest("why is not a reason of an answer").WriteJSON(w)
		return
	}
	// One more than the page tells whether there is a next one.
	list, err := h.results.Groups(ctx, c, id, v, why, p.PerPage+1, p.Offset())
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AICheckGroupList{Page: p.Page, PerPage: p.PerPage, HasMore: len(list) > p.PerPage}
	list = list[:min(len(list), p.PerPage)]
	out.Data = make([]AICheckGroup, len(list))
	for i, g := range list {
		out.Data[i] = groupView(g)
	}
	writeJSONOK(w, out)
}

// AICheckGroupList is a page of groups.
type AICheckGroupList struct {
	Data    []AICheckGroup `json:"data"`
	Page    int            `json:"page"`
	PerPage int            `json:"per_page"`
	HasMore bool           `json:"has_more"`
}

// Group handles GET /api/v1/findings/ai-checks/{id}/answer-groups/{key}
// @Summary      Get a group of an AI check
// @Description  Its findings, serious ones first, and the sample you have to open before you decide the group.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id        path   string  true   "Check ID"
// @Param        key       path   string  true   "Group key"
// @Param        reason    query  string  false  "Only the findings and the sample of this reason"
// @Param        one_by_one  query  bool  false  "Only waiting findings that are dismissed one by one: critical, high and known exploited"
// @Param        page      query  int     false  "Page number"  default(1)
// @Param        per_page  query  int     false  "Items per page"  default(50)
// @Success      200  {object}  AICheckGroupView
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/answer-groups/{key} [get]
func (h *AICheckHandler) Group(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	p, ok := listPage(w, r, 50)
	if !ok {
		return
	}
	g, err := h.results.Group(ctx, c, id, chi.URLParam(r, "key"), aicheckapp.Part{Reason: r.URL.Query().Get("reason"), OneByOne: r.URL.Query().Get("one_by_one") == queryParamTrue})
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AICheckGroupView{AICheckGroup: groupView(g.Group), Items: []AICheckGroupFinding{}, Total: len(g.Findings), Page: p.Page, PerPage: p.PerPage, Sample: make([]AICheckGroupFinding, len(g.Sample)), PerReason: g.PerReason}
	for i, f := range g.Sample {
		out.Sample[i] = groupFindingView(f)
	}
	out.Reasons = make([]AICheckReason, len(g.Reasons))
	for i, x := range g.Reasons {
		out.Reasons[i] = AICheckReason(x)
	}
	from := min(p.Offset(), len(g.Findings))
	for _, f := range g.Findings[from:min(from+p.PerPage, len(g.Findings))] {
		out.Items = append(out.Items, groupFindingView(f))
	}
	writeJSONOK(w, out)
}

// OneByOne handles GET /api/v1/findings/ai-checks/{id}/one-by-one
// @Summary      List what is dismissed one by one
// @Description  The waiting likely false positives of all groups that are critical, high or known exploited, the most dangerous first.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id        path   string  true   "Check ID"
// @Param        page      query  int     false  "Page number"  default(1)
// @Param        per_page  query  int     false  "Items per page"  default(50)
// @Success      200  {object}  AICheckSingles
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/one-by-one [get]
func (h *AICheckHandler) OneByOne(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.caller(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	p, ok := listPage(w, r, 50)
	if !ok {
		return
	}
	all, total, err := h.results.OneByOne(ctx, c, id, p.PerPage, p.Offset())
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AICheckSingles{Items: make([]AICheckSingle, len(all)), Total: total, Page: p.Page, PerPage: p.PerPage}
	for i, s := range all {
		out.Items[i] = AICheckSingle{AICheckGroupFinding: groupFindingView(s.GroupFinding), Group: s.Group, Answer: string(s.Verdict)}
	}
	writeJSONOK(w, out)
}

// Open handles GET /api/v1/findings/ai-checks/{id}/answers/{finding_id}
// @Summary      Open the AI's answer to a finding
// @Description  The finding counts as opened by you, which deciding its group needs.
// @Tags         AI Triage
// @Produce      json
// @Security     BearerAuth
// @Param        id         path  string  true  "Check ID"
// @Param        finding_id  path  string  true  "Finding ID"
// @Success      200  {object}  AICheckAnswer
// @Failure      404  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/answers/{finding_id} [get]
func (h *AICheckHandler) Open(w http.ResponseWriter, r *http.Request) {
	// A program that reads the page has not looked at the finding for its person.
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	f, ok := aiCheckID(w, r, aiCheckFindingID)
	if !ok {
		return
	}
	o, err := h.results.Open(ctx, c, id, f)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSONOK(w, AICheckAnswer{AIGenerated: true, Verdict: string(o.Verdict), Why: string(o.Why), Reasons: o.Reasons, Missing: o.Missing, Cut: o.Cut, Second: string(o.Second),
		Model: o.Model, At: &o.At, Together: o.Together, Changed: o.Changed})
}

// order reads a decision and checks the permission its kind needs.
func (h *AICheckHandler) order(w http.ResponseWriter, r *http.Request) (o aicheckapp.Order, token string, ok bool) {
	var req DecideAICheckRequest
	if !readAICheckBody(w, r, &req) {
		return o, "", false
	}
	if len([]rune(req.Note)) > 2000 || len(req.ClosureReason) > 64 || len(req.Reason) > 256 || len(req.Token) > 256 {
		apierror.BadRequest("note (2000), closure_reason (64), reason or token is too long").WriteJSON(w)
		return o, "", false
	}
	o = aicheckapp.Order{Choice: aicheck.Choice(req.Choice), Reason: req.Reason, Note: req.Note, ClosureReason: req.ClosureReason}
	need := permission.FindingsWrite
	switch o.Choice {
	case aicheck.ChoiceFalsePositive:
	case aicheck.ChoiceReal:
		need = permission.FindingsStatus
	default:
		apierror.BadRequest("choice is real or false_positive").WriteJSON(w)
		return o, "", false
	}
	if !middleware.HasPermission(r.Context(), need.String()) {
		apierror.Forbidden("You do not have permission to do this").WriteJSON(w)
		return o, "", false
	}
	if req.FindingID != "" {
		id, err := shared.IDFromString(req.FindingID)
		if err != nil {
			apierror.BadRequest("finding_id must be a finding id").WriteJSON(w)
			return o, "", false
		}
		o.Finding = id
	}
	return o, req.Token, true
}

// failDecision answers an error of the check, or of the dismissal under it.
func (h *AICheckHandler) failDecision(w http.ResponseWriter, err error) {
	for _, own := range []error{aicheck.ErrNotOpened, aicheck.ErrPerReason, aicheck.ErrSetChanged, aicheck.ErrAdviseOnly, aicheck.ErrNotNow, aicheck.ErrNotFromThis} {
		if errors.Is(err, own) {
			h.fail(w, err)
			return
		}
	}
	if h.findings != nil && !errors.Is(err, shared.ErrNotFound) { //errmap:ok not an answer: picks which writer answers
		h.findings.writeBulkDismissError(w, err)
		return
	}
	h.fail(w, err)
}

// Preview handles POST /api/v1/findings/ai-checks/{id}/answer-groups/{key}/preview
// @Summary      Preview a decision about a group
// @Description  How many findings are decided now, need a second person, changed since the answer, or have to be decided one by one. Changes nothing. At most 500 findings.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path  string                true  "Check ID"
// @Param        key      path  string                true  "Group key"
// @Param        request  body  DecideAICheckRequest  true  "Choice, reason and note"
// @Success      200  {object}  AICheckPreview
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/answer-groups/{key}/preview [post]
func (h *AICheckHandler) Preview(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	o, _, ok := h.order(w, r)
	if !ok {
		return
	}
	p, err := h.results.Preview(ctx, c, id, chi.URLParam(r, "key"), o)
	if err != nil {
		h.failDecision(w, err)
		return
	}
	writeJSONOK(w, AICheckPreview{Token: p.Token, DecideNow: p.Done, ToApproval: p.Approval, NotAllowed: p.NotAllowed, Changed: p.Changed, OneByOne: p.OneByOne,
		Remaining: p.Remaining, StepUpRequired: p.StepUpRequired, NoteMinLength: p.NoteMinLength})
}

// Decide handles POST /api/v1/findings/ai-checks/{id}/answer-groups/{key}/apply
// @Summary      Decide a group of an AI check
// @Description  Carries out what the preview showed, for exactly those findings (409 when they changed). A false positive goes the way of a
// @Description  dismissal of several findings: the same rights, limits, approvals, sign-in check and undo. The same token again gives the same reply.
// @Tags         AI Triage
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path  string                true  "Check ID"
// @Param        key      path  string                true  "Group key"
// @Param        request  body  DecideAICheckRequest  true  "The previewed decision and its token"
// @Success      200  {object}  AICheckDecision
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/answer-groups/{key}/apply [post]
func (h *AICheckHandler) Decide(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	o, token, ok := h.order(w, r)
	if !ok {
		return
	}
	d, err := h.results.Decide(ctx, c, id, chi.URLParam(r, "key"), o, token)
	// Before the error: findings that are decided are in the audit log, also
	// when the check could not write its own record.
	if d != nil && d.Now {
		h.record(r, auditdom.ActionAICheckDecided, id, map[string]any{"choice": string(d.Choice), "decision_id": d.ID.String(), "bulk_id": optionalID(d.Bulk), "counts": d.Counts, "ai_model": d.Model})
	}
	if err != nil {
		h.failDecision(w, err)
		return
	}
	writeJSONOK(w, AICheckDecision{Choice: string(d.Choice), Counts: d.Counts, BulkID: optionalID(d.Bulk)})
}

var aiCheckExportColumns = []string{aiCheckFindingID, "title", "location", "severity", "status", "kind", "tool", "check", "parameter", "ai_generated", "answer", "why", "reasons", "model", "answered_at", "decision"} //nolint:goconst // names of columns

// Export handles GET /api/v1/findings/ai-checks/{id}/export
// @Summary      Export the answers of an AI check
// @Description  CSV with one row for each finding you may open that has an answer: the answer, its reasons, the model and what people decided.
// @Description  An answer that is not shown before the trial is judged has a row without it, last in the file, with "held_back" as the reason.
// @Description  No quotes and no evidence. Needs findings:export; one export per person at a time; audited.
// @Tags         AI Triage
// @Produce      text/csv
// @Security     BearerAuth
// @Param        id  path  string  true  "Check ID"
// @Success      200  {string}  string  "CSV"
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /findings/ai-checks/{id}/export [get]
func (h *AICheckHandler) Export(w http.ResponseWriter, r *http.Request) {
	ctx, c, ok := h.person(w, r)
	if !ok {
		return
	}
	id, ok := aiCheckID(w, r, "id")
	if !ok {
		return
	}
	var out *csv.Writer
	held := 0
	start := func() error {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="ai-check-`+time.Now().UTC().Format("20060102-150405")+`.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Trailer", "X-Export-Rows, X-Export-Complete")
		out = csv.NewWriter(w)
		return out.Write(aiCheckExportColumns)
	}
	middleware.WholeOrBroken(ctx)
	n, err := h.checks.Export(ctx, c, id, func(e aicheck.Exported) error {
		if out == nil {
			if err := start(); err != nil {
				return err
			}
		}
		at := ""
		if e.At != nil {
			at = e.At.UTC().Format(time.RFC3339)
		}
		byAI, why := queryParamTrue, string(e.Why)
		if e.HeldBack {
			held++
			byAI, why = queryParamFalse, "held_back"
		}
		cells := []string{e.Finding.String(), e.Title, e.Location, e.Severity, e.Status, e.Kind, e.Tool, e.Name, e.Parameter, byAI, string(e.Verdict), why, e.Reasons, e.Model, at, string(e.Choice)}
		for i := range cells {
			cells[i] = csvSafe(cells[i])
		}
		return out.Write(cells)
	})
	if err != nil && out == nil {
		h.fail(w, err)
		return
	}
	if out == nil { // no answer yet: the header row
		err = start()
	}
	out.Flush()
	err = errors.Join(err, out.Error())
	w.Header().Set("X-Export-Rows", strconv.Itoa(n))
	w.Header().Set("X-Export-Complete", strconv.FormatBool(err == nil))
	if err != nil {
		h.logger.Warn("export of an AI check ended early", "rows", n, "error", logger.SanitizeError(err))
		middleware.AbortResponse(ctx)
	}
	h.record(r, auditdom.ActionDataExported, id, map[string]any{"rows": n, "held_back": held, metaFormat: exportFormatCSV, "complete": err == nil})
}
