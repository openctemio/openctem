package aitriage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Request errors the HTTP layer maps to distinct answers (errors.Is). None of
// them wraps shared.ErrForbidden: "AI is not available here" is not "you may
// not do this", and the person needs to know which one it is.
var (
	// ErrPlatformAINotSetUp: the organization uses platform AI and the
	// platform administrator has not set up a provider.
	ErrPlatformAINotSetUp = errors.New("platform AI is not set up on this installation")
	// ErrAIDisabled: AI triage is off for the organization.
	ErrAIDisabled = errors.New("AI triage is turned off for this organization")
	// ErrOwnProviderNotAllowed: the organization uses its own AI provider and
	// the platform policy no longer allows that.
	ErrOwnProviderNotAllowed = errors.New("the platform does not allow organizations to use their own AI provider")
	// ErrPolicyRestricted: the organization's AI data policy keeps this
	// finding's content on the platform (pentest TLP limit, campaign with AI
	// off).
	ErrPolicyRestricted = errors.New("the organization's AI data policy keeps this finding away from AI")
	// ErrAIAgentOnIt: an AI agent somebody connected checks the finding now; one
	// agent at a time does (docs/specs/agent-work.md).
	ErrAIAgentOnIt = errors.New("an AI agent is checking this finding")
)

// Failure codes stored on a failed triage (error_message), sent to the web
// UI, workflows, the activity feed and the audit log. They are fixed values:
// raw internal error text (database, provider, network) never leaves the
// server log. The web UI translates each code.
const (
	FailInternal         = "internal_error"
	FailPolicyRestricted = "ai_policy_restricted"
	FailAIDisabled       = "ai_disabled"
	FailNotConfigured    = "provider_not_configured"
	FailRateLimited      = "provider_rate_limited"
	FailAuth             = "provider_auth_failed"
	FailQuota            = "provider_quota_exceeded"
	FailTimeout          = "provider_timeout"
	FailUnavailable      = "provider_unavailable"
	FailContentBlocked   = "content_blocked"
	FailInputTooLarge    = "input_too_large"
	FailInvalidResponse  = "invalid_response"
	FailEmptyResponse    = "empty_response"
	// FailAnswerIncomplete: no severity, no reason for it or no summary.
	FailAnswerIncomplete = "answer_incomplete"
	// FailModelUnfit: like the two above, and so were most of the model's last
	// answers. Trying again does not help, another model does.
	FailModelUnfit      = "model_unfit"
	FailBudgetExhausted = "budget_exhausted"
	// FailOwnLimit: the organization's own monthly stop for its own key.
	FailOwnLimit            = "own_limit_reached"
	FailBudgetUnavailable   = "budget_unavailable"
	FailTokenLimit          = "token_limit_exceeded"
	FailEnqueue             = "enqueue_failed"
	FailStuck               = "stuck_timeout"
	FailFindingNotAvailable = "finding_not_available"
	// FailUseCaseOff: the organization turned the triage AI use case off.
	FailUseCaseOff = "ai_use_case_off"
	// FailNothingToSend: no field of the finding is within the triage use
	// case's data class ceiling.
	FailNothingToSend = "nothing_to_send"
	// FailAnswerCut: the answer stopped at the token limit. Nothing of it is kept.
	FailAnswerCut = "answer_cut"
	// The provider does not have the configured model, or the key may not use
	// it: the organization's own choice, or the platform's.
	FailModelNotAvailable         = "model_not_available"
	FailPlatformModelNotAvailable = "platform_model_not_available"
	// FailWaitedTooLong: no place at the model came free within MaxWait.
	FailWaitedTooLong = "waited_too_long"
	// The connection is not right. Asking again does not help until somebody
	// changes it: the key may not use this or a gateway's rule blocked it, nothing
	// answers in this format at the address, something else answered (a sign-in
	// page, a proxy), the certificate is not trusted, or the server does not take
	// the request.
	FailAccessDenied  = "access_denied"
	FailWrongAddress  = "wrong_address"
	FailNotAnAIAnswer = "not_an_ai_answer"
	FailCertificate   = "certificate"
	FailNotSupported  = "request_not_supported"
	// FailRequesterGone: nobody who asked may see the finding any more.
	FailRequesterGone = "requester_gone"
	// FailCanceled: everybody who asked took it back.
	FailCanceled = "canceled"
	// FailJoinedOther: another run of the same finding answers it.
	FailJoinedOther = "joined_other_run"
	// FailAIAgentOnIt: an AI agent somebody connected checks the finding now.
	FailAIAgentOnIt = "ai_agent_on_it"
)

var failureCodes = map[string]bool{
	FailInternal: true, FailPolicyRestricted: true, FailAIDisabled: true, FailNotConfigured: true, FailRateLimited: true,
	FailAuth: true, FailQuota: true, FailTimeout: true, FailUnavailable: true, FailContentBlocked: true,
	FailInputTooLarge: true, FailInvalidResponse: true, FailEmptyResponse: true, FailBudgetExhausted: true, FailOwnLimit: true,
	FailBudgetUnavailable: true, FailTokenLimit: true, FailEnqueue: true, FailStuck: true,
	FailFindingNotAvailable: true, FailUseCaseOff: true, FailNothingToSend: true,
	FailAnswerCut: true, FailAnswerIncomplete: true, FailModelUnfit: true, FailModelNotAvailable: true, FailPlatformModelNotAvailable: true,
	FailWaitedTooLong: true, FailRequesterGone: true, FailCanceled: true, FailJoinedOther: true,
	FailAccessDenied: true, FailWrongAddress: true, FailNotAnAIAnswer: true, FailCertificate: true, FailNotSupported: true, FailAIAgentOnIt: true,
}

// unusableAnswers are the failures of a model that answered: nothing in the answer
// could be used.
var unusableAnswers = []string{FailInvalidResponse, FailAnswerIncomplete, FailEmptyResponse, FailModelUnfit}

// The rule of a check that stands still, for single requests: 10 of the last 20.
const (
	lastAnswers   = 20
	mostlyNoUse   = 10
	answersNotOld = 30 * 24 * time.Hour
)

// AnswerCounter counts how many of a model's newest answers in an organization
// ended with one of the codes. Answers before since do not count.
type AnswerCounter interface {
	FailedAnswers(ctx context.Context, tenantID shared.ID, model string, codes []string, last int, since time.Time) (int, error)
}

// transientFailures are retried by the job queue while attempts are left;
// every other code fails the triage at once.
var transientFailures = map[string]bool{
	FailInternal: true, FailRateLimited: true, FailTimeout: true, FailUnavailable: true,
	FailBudgetUnavailable: true,
}

// PublicFailureCode is the code shown for a stored error. Rows written before
// codes existed may hold raw text; they read as internal_error.
func PublicFailureCode(stored string) string {
	if stored == "" {
		return ""
	}
	if failureCodes[stored] {
		return stored
	}
	return FailInternal
}

// typedFailures are the errors of the AI client, the first that fits.
var typedFailures = []struct {
	is   error
	code string
}{
	{llm.ErrModelNotAvailable, FailModelNotAvailable},
	{llm.ErrRefused, FailContentBlocked},
	{llm.ErrQuota, FailQuota},
	{llm.ErrAuthFailed, FailAuth},
	{llm.ErrAccessDenied, FailAccessDenied},
	{llm.ErrWrongAddress, FailWrongAddress},
	{llm.ErrNotAnAIAnswer, FailNotAnAIAnswer},
	{llm.ErrInputTooLarge, FailInputTooLarge},
	{llm.ErrCertificate, FailCertificate},
	{llm.ErrNotSupported, FailNotSupported},
	{llm.ErrTimeout, FailTimeout},
	{llm.ErrUnavailable, FailUnavailable},
	{llm.ErrRateLimited, FailRateLimited},
	{llm.ErrInvalidResponse, FailInvalidResponse},
}

// categorizeError maps a provider error to a failure code. The error itself
// is logged by the caller and never stored.
func categorizeError(err error) string {
	return FailureCode(err)
}

// FailureCode maps a provider error to one of the fixed failure codes. The
// raw error text is never part of the answer.
//
//nolint:cyclop // Switch/case for error categorization is naturally branchy.
func FailureCode(err error) string {
	if err == nil {
		return FailInternal
	}
	errLower := strings.ToLower(err.Error())
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(errLower, s) {
				return true
			}
		}
		return false
	}
	// Typed errors first: their text may hold any of the words below.
	for _, c := range typedFailures {
		if errors.Is(err, c.is) {
			return c.code
		}
	}
	switch {
	case has("rate limit", "429"):
		return FailRateLimited
	case has("unauthorized", "401", "invalid api key", "authentication"):
		return FailAuth
	// Before quota: "context deadline exceeded" and "Client.Timeout exceeded"
	// contain "exceeded", and a timeout is retried while quota is not.
	case errors.Is(err, llm.ErrContextCanceled) || errors.Is(err, context.DeadlineExceeded) ||
		has("context", "timeout", "deadline"):
		return FailTimeout
	case has("quota", "billing", "insufficient", "exceeded"):
		return FailQuota
	case has("content_filter", "safety", "blocked"):
		return FailContentBlocked
	case errors.Is(err, llm.ErrTokenLimitExceeded) || has("token"):
		return FailInputTooLarge
	case has("500", "502", "503", "server error"):
		return FailUnavailable
	case has("parse", "invalid response"):
		return FailInvalidResponse
	case errors.Is(err, llm.ErrProviderNotConfigured) || has("not configured"):
		return FailNotConfigured
	default:
		return FailUnavailable
	}
}

// unfit turns the failure of one answer into the one of its model when most of
// the model's last answers here could not be used either. A check of many findings
// has its own rule and stands still.
func (s *AITriageService) unfit(ctx context.Context, result *aitriagedom.TriageResult, code string) string {
	counter, ok := s.triageRepo.(AnswerCounter)
	if !ok || ofCheck(ctx) || !slices.Contains(unusableAnswers, code) || result.LLMModel() == "" {
		return code
	}
	// This one is not stored yet.
	n, err := counter.FailedAnswers(ctx, result.TenantID(), result.LLMModel(), unusableAnswers, lastAnswers-1, time.Now().Add(-answersNotOld))
	if err != nil {
		s.logger.Warn("AI triage: last answers not counted", "error", err, "result_id", result.ID().String())
		return code
	}
	if n+1 >= mostlyNoUse {
		return FailModelUnfit
	}
	return code
}
