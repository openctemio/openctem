package aitriage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The questions of an AI check of many findings
// (docs/specs/ai-check-findings.md): what is asked, and the answer the platform
// keeps. The answer changes nothing on the finding.

// QuestionEvidence is what a scanner recorded about a finding, as far as the
// connection may get it.
type QuestionEvidence struct {
	Texts      []aiquestion.Text
	Notes      []string
	Suspicious bool
	// GroupKey is the same for findings whose evidence differs only in the asset's
	// own names. Empty: the finding is asked by itself.
	GroupKey string
	// Parameter is the weak parameter of a web finding, "place:name".
	Parameter string
	// Unclear: the stored finding may name one parameter and describe another.
	Unclear bool
	Enough  func(code bool) (bool, []aipolicy.Field)
	// Missing says why a part is not there: "off" (the switch of the connection),
	// "class" (the data level), or another reason.
	Missing map[aipolicy.Field]string
	// Recorded counts what is stored, sent or not. nil: that cannot be told.
	Recorded func(ctx context.Context) (int, error)
}

// EvidenceReader reads it. An error means that nothing may be sent.
type EvidenceReader interface {
	// ForQuestion reads the switch of the connection now. hosts are the names and
	// addresses of the finding's own asset.
	ForQuestion(ctx context.Context, f *vulnerability.Finding, conn tenant.AIConnection, ceiling aipolicy.Class, hosts []string) (QuestionEvidence, error)
	// Sends: the connection gets what scanners recorded, now.
	Sends(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection, ceiling aipolicy.Class) (bool, error)
}

// VerdictKeeper stores the answer of a run.
type VerdictKeeper interface {
	KeepVerdict(ctx context.Context, tenant, run shared.ID, v aicheck.Kept) error
}

// SetCheckQuestions wires the questions of AI checks. Without evidence the
// answer "likely false positive" is not possible.
func (s *AITriageService) SetCheckQuestions(k VerdictKeeper, e EvidenceReader) {
	s.verdicts, s.evidence = k, e
}

var errNoVerdicts = errors.New("AI check: the answers cannot be stored")

// checkInput marks the input of a check's run: a press asks for more than a
// check does, so it never takes over a check's answer.
const checkInput = "check:"

// readEvidence reads what a scanner recorded about the finding, as far as the
// connection may get it. An error means that nothing may be sent.
func (s *AITriageService) readEvidence(ctx context.Context, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection) (QuestionEvidence, error) {
	if s.evidence == nil {
		return QuestionEvidence{}, nil
	}
	hosts, err := s.assetNames(ctx, f.TenantID(), f)
	if err != nil {
		return QuestionEvidence{}, err
	}
	return s.evidence.ForQuestion(ctx, f, conn, ceiling, hosts)
}

func (s *AITriageService) questionOf(ctx context.Context, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, m *aimask.Masker, leaks codeview.Hidden) (*aiquestion.Question, QuestionEvidence, error) {
	e, err := s.readEvidence(ctx, f, ceiling, conn)
	if err != nil {
		return nil, e, err
	}
	q, err := aiquestion.New(aiquestion.Input{Finding: f, Ceiling: ceiling, Masker: m, Hidden: leaks, Evidence: e.Texts, Notes: e.Notes,
		Suspicious: e.Suspicious, Parameter: e.Parameter, Enough: e.Enough})
	if err == nil {
		q.Until(ctx)
	}
	return q, e, err
}

// checkedCall sends one prompt. A nil answer comes with the error the run ends
// or waits with.
type checkedCall func(system, prompt string) (*llm.CompletionResponse, error)

// answerCheck asks a question of a check, twice for a dangerous finding, and
// stores the answer before the run counts as completed.
func (s *AITriageService) answerCheck(ctx context.Context, run *aitriagedom.TriageResult, f *vulnerability.Finding, ceiling aipolicy.Class,
	conn tenant.AIConnection, m *aimask.Masker, leaks codeview.Hidden, provider llm.Provider, send checkedCall, fail func(string) error) error {
	if s.verdicts == nil {
		s.logger.Error("AI check: question not asked", "error", errNoVerdicts)
		return fail(FailInternal)
	}
	q, _, err := s.questionOf(ctx, f, ceiling, conn, m, leaks)
	if errors.Is(err, aiquestion.ErrNothingToSend) {
		return s.failTriage(ctx, run, FailNothingToSend)
	}
	if err != nil {
		s.logger.Error("AI check: question not built", "error", err, "result_id", run.ID().String())
		return fail(FailInternal)
	}
	run.SetInput(checkInput + q.Hash())
	first := &llm.CompletionResponse{}
	if !q.ValueHidden {
		if first, err = send(q.System, q.User); err != nil {
			return err
		}
	}
	a := q.Read(first.Content)
	if ctx.Err() != nil { // the time ended during the search: nothing is kept
		return ctx.Err()
	}
	if a.Why == aicheck.WhyNoAnswer {
		// Nobody has checked it: asked once more, and then a person looks.
		return s.failTriage(ctx, run, FailInvalidResponse)
	}
	in, out := first.PromptTokens, first.CompletionTokens
	kept := keptOf(q, a)
	if !q.ValueHidden {
		kept.First, kept.Question, kept.Model = a.Verdict, aiquestion.Version, aicheck.ModelName(first.Model)
	}
	if a.Verdict != aicheck.CannotTell && aicheck.AskTwice(string(f.Severity()), f.IsInKEV()) {
		// The same question again: nothing in it tells of the first answer. It is
		// built anew, so that it is masked by the setting as it is now.
		again, now, err := s.newTriageMasker(ctx, run.TenantID(), f, ceiling, conn)
		if err != nil {
			s.logger.Error("AI check: masking not available for the second question", "error", err, "result_id", run.ID().String())
			return fail(FailInternal)
		}
		q2, _, err := s.questionOf(ctx, f, ceiling, conn, again, now.Hidden)
		if err != nil {
			s.logger.Error("AI check: second question not built", "error", err, "result_id", run.ID().String())
			return fail(FailInternal)
		}
		second, err := send(q2.System, q2.User)
		if err != nil {
			return err
		}
		b := q2.Read(second.Content)
		if b.Why == aicheck.WhyNoAnswer {
			return s.failTriage(ctx, run, FailInvalidResponse)
		}
		in, out = in+second.PromptTokens, out+second.CompletionTokens
		kept.Decided, kept.Second = aicheck.Second(a.Decided, b.Decided), b.Verdict
		if name := aicheck.ModelName(second.Model); name != kept.Model {
			kept.SecondModel = name
		}
	}
	if err := s.verdicts.KeepVerdict(ctx, run.TenantID(), run.ID(), kept); err != nil {
		s.logger.Error("AI check: answer not stored", "error", err, "result_id", run.ID().String())
		return fail(FailInternal)
	}
	if err := run.MarkCompleted(aitriagedom.TriageAnalysis{Provider: provider.Name(), Model: provider.Model(), PromptTokens: in, CompletionTokens: out}); err != nil {
		return s.failTriage(ctx, run, FailInternal)
	}
	if err := s.triageRepo.Update(ctx, run); err != nil {
		s.logger.Error("AI check: run not saved", "error", err, "result_id", run.ID().String())
		return s.failTriage(ctx, run, FailInternal)
	}
	metrics.AITriageRunsTotal.WithLabelValues("completed").Inc()
	return nil
}

// groundFor asks the question of an AI check after an analysis that leans to a
// false positive: does what was recorded show it? The question does not know the
// first answer. It returns the answer (nil: there is none), and why no request
// may be filed on it. The analysis is there already, so no failure here loses it.
func (s *AITriageService) groundFor(ctx context.Context, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection,
	ask checkedCall, analysis *aitriagedom.TriageAnalysis) (looked *aicheck.Kept, notFiled string) {
	if s.evidence == nil {
		return nil, aitriagedom.NotFiledNoEvidence
	}
	// Masked by the setting as it is now.
	m, in, err := s.newTriageMasker(ctx, f.TenantID(), f, ceiling, conn)
	if err != nil {
		s.logger.Error("AI triage: masking not available for the evidence", "error", err, "finding_id", f.ID().String())
		return nil, aitriagedom.NotFiledNoAnswer
	}
	q, _, err := s.questionOf(ctx, f, ceiling, conn, m, in.Hidden)
	if errors.Is(err, aiquestion.ErrNothingToSend) {
		return nil, aitriagedom.NotFiledNoEvidence
	}
	if err != nil {
		s.logger.Error("AI triage: evidence not read", "error", err, "finding_id", f.ID().String())
		return nil, aitriagedom.NotFiledNoAnswer
	}
	if q.ValueHidden {
		kept := keptOf(q, q.Read(""))
		return &kept, aitriagedom.NotFiledNoEvidence
	}
	res, err := ask(q.System, q.User)
	if res != nil {
		analysis.PromptTokens += res.PromptTokens
		analysis.CompletionTokens += res.CompletionTokens
	}
	if err != nil || res == nil || res.Cut() {
		s.logger.Warn("AI triage: no answer about the evidence", "error", err, "finding_id", f.ID().String())
		return nil, aitriagedom.NotFiledNoAnswer
	}
	kept := keptOf(q, q.Read(res.Content))
	if kept.Why == aicheck.WhyNoAnswer {
		return nil, aitriagedom.NotFiledNoAnswer
	}
	if kept.Verdict != aicheck.LikelyFalsePositive || len(kept.Reasons) == 0 {
		return &kept, aitriagedom.NotFiledNoEvidence
	}
	return &kept, ""
}

// KindOf groups the sources of findings the way a trial does.
func KindOf(src vulnerability.FindingSource) string {
	switch src {
	case vulnerability.FindingSourceDAST:
		return "web"
	case vulnerability.FindingSourceEASM:
		return "attack_surface"
	case vulnerability.FindingSourceVA:
		return "network"
	case vulnerability.FindingSourceSAST, vulnerability.FindingSourceSARIF:
		return "code"
	case vulnerability.FindingSourceSCA, vulnerability.FindingSourceSCATool, vulnerability.FindingSourceContainer:
		return "dependencies"
	case vulnerability.FindingSourceIaC:
		return "infrastructure_code"
	case vulnerability.FindingSourceCSPM:
		return "cloud"
	case vulnerability.FindingSourceSecret:
		return "secrets"
	case vulnerability.FindingSourcePentest, vulnerability.FindingSourceRedTeam, vulnerability.FindingSourceBugBounty:
		return "people"
	}
	return "other"
}

// askedAlone reports findings that never share an answer: a leaked secret and
// what a person wrote.
func askedAlone(f *vulnerability.Finding) bool {
	switch KindOf(f.Source()) {
	case "secrets", "people":
		return true
	}
	return carriesSecret(f)
}

// DescribeForCheck says for each finding what a check needs to know before it is
// asked. A finding that is not there is not in the reply. SECURITY: the prompts
// are built with a fixed key, hashed and thrown away.
func (s *AITriageService) DescribeForCheck(ctx context.Context, tenantID shared.ID, findings []shared.ID) ([]aicheck.Item, error) {
	settings, err := s.loadAISettings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	useCase, err := s.triageSetting(ctx, tenantID, settings.Connection())
	if err != nil {
		return nil, err
	}
	ceiling, err := aipolicy.ParseClass(string(useCase.Ceiling))
	if err != nil {
		return nil, err
	}
	settings.Mode = settings.EffectiveMode()
	out := make([]aicheck.Item, 0, len(findings))
	for _, id := range findings {
		f, err := s.findingRepo.GetByID(ctx, tenantID, id)
		if errors.Is(err, shared.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		it, err := s.describe(ctx, tenantID, f, ceiling, settings.Connection())
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, nil
}

// answerTokens is about how long an answer is.
const answerTokens = 400

func (s *AITriageService) describe(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection) (aicheck.Item, error) {
	it := aicheck.Item{Finding: f.ID(), Kind: KindOf(f.Source()), Tool: f.ToolName(), Check: f.RuleID()}
	if f.Status().IsClosed() {
		it.LeftOut = aicheck.LeftOutClosed
		return it, nil
	}
	if err := s.checkEgress(ctx, tenantID, f); errors.Is(err, ErrPolicyRestricted) {
		it.LeftOut = aicheck.LeftOutPolicy
		return it, nil
	} else if err != nil {
		return it, err
	}
	m, in, err := s.maskerWithKey(ctx, tenantID, f, ceiling, conn, make([]byte, aimask.KeySize))
	if err != nil {
		return it, err
	}
	q, e, err := s.questionOf(ctx, f, ceiling, conn, m, in.Hidden)
	if errors.Is(err, aiquestion.ErrNothingToSend) {
		it.LeftOut = aicheck.LeftOutNothing
		return it, nil
	}
	if err != nil {
		return it, err
	}
	it.Parameter, it.ThisOnly, it.NoGround = e.Parameter, e.Unclear, noGround(f, q, e)
	it.Input = hashOf(q.Hash(), string(f.IdentityKey()), e.Parameter, e.GroupKey)
	it.Tokens = estimateTokens(q.System) + estimateTokens(q.User) + answerTokens
	if aicheck.AskTwice(string(f.Severity()), f.IsInKEV()) {
		it.Tokens *= 2
	}
	it.Key = f.ID().String()
	if q.ValueHidden { // nobody is asked, and it says nothing about another one
		it.Tokens, it.ThisOnly = 0, true
		return it, nil
	}
	if e.GroupKey != "" && !e.Unclear && !q.Orders && !askedAlone(f) {
		names, err := s.assetNames(ctx, tenantID, f)
		if err != nil {
			return it, err
		}
		it.Key = hashOf(f.ToolName(), f.ToolVersion(), f.RuleID(), string(f.Source()), string(f.Severity()), string(ceiling), e.Parameter, e.GroupKey, q.Same(names...))
	}
	return it, nil
}

// noGround says why the question cannot be answered with "likely false positive".
func noGround(f *vulnerability.Finding, q *aiquestion.Question, e QuestionEvidence) aicheck.NoGround {
	if q.FalsePositivePossible {
		return ""
	}
	if q.ValueHidden {
		return aicheck.GroundValueHidden
	}
	why := aicheck.GroundNever // nothing would be enough
	for _, field := range q.Needs {
		switch lacks := e.Missing[field]; {
		case lacks == "off":
			return aicheck.GroundSwitchOff
		case lacks == "class", field == aipolicy.FieldFindingSnippet && (!aiquestion.NoCode(f.Snippet()) || !aiquestion.NoCode(f.ContextSnippet())):
			if why != aicheck.GroundNotRecorded {
				why = aicheck.GroundDataLevel
			}
		default:
			why = aicheck.GroundNotRecorded
		}
	}
	// Without lines of code the output of the tool can do for these.
	if why == aicheck.GroundNotRecorded && KindOf(f.Source()) != "code" {
		switch e.Missing[aipolicy.FieldFindingOutput] {
		case "off":
			return aicheck.GroundSwitchOff
		case "class":
			return aicheck.GroundDataLevel
		}
	}
	if why == aicheck.GroundNotRecorded && q.FewLines {
		return aicheck.GroundTooFewLines
	}
	return why
}

// assetNames are the names and addresses of the finding's own asset.
func (s *AITriageService) assetNames(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) ([]string, error) {
	if s.masking == nil {
		return nil, nil
	}
	return s.masking.AssetNames(ctx, tenantID, f)
}

func hashOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// PlaceForCheck says where a check's questions go now, and why none may be asked.
func (s *AITriageService) PlaceForCheck(ctx context.Context, tenantID shared.ID) (p aicheck.Place, err error) {
	a, err := s.readyToAsk(ctx, tenantID)
	switch {
	case errors.Is(err, ErrAIDisabled), errors.Is(err, ErrUseCaseOff), errors.Is(err, ErrOwnProviderNotAllowed), errors.Is(err, ErrPlatformAINotSetUp):
		return aicheck.Place{Held: aicheck.HeldNotAllowed}, nil
	case err != nil:
		return p, err
	}
	useCase, err := s.triageSetting(ctx, tenantID, a.settings.Connection())
	if err != nil {
		return p, err
	}
	provider, err := s.llmFactory.CreateProviderForTenant(tenantID.String(), a.settings)
	if errors.Is(err, llm.ErrConnectionChanged) {
		return p, err
	}
	if errors.Is(err, llm.ErrUnavailable) {
		return aicheck.Place{Held: aicheck.HeldAway}, nil
	}
	if err != nil {
		return aicheck.Place{Held: aicheck.HeldNotAllowed}, nil //nolint:nilerr // a connection that is not set up: the check says so
	}
	p.Connection, p.AskTime = a.connection, 2*smallTime(provider)+time.Minute // smallTime counts the wait for a place; the minute is for what is read before
	if p.Fingerprint, err = s.fingerprint(ctx, tenantID, a.settings, provider, useCase); err != nil {
		return p, err
	}
	if p.SavedAt, err = s.savedAt(ctx, a.settings); err != nil {
		return p, err
	}
	if s.budget != nil {
		if err := s.budget.Check(ctx, tenantID, a.settings.Payer(), 1, false); errors.Is(err, ErrBudgetExceeded) {
			p.Held = aicheck.HeldBudget
		} else if err != nil {
			return p, err
		}
	}
	at, err := s.queue.PausedSince(ctx, a.connection, aitriagedom.PauseOrg(tenantID))
	p.Paused = at != nil
	return p, err
}

const (
	// probeTime is the shortest time the small question of AnswersForCheck gets.
	probeTime = 2 * time.Minute
	// probeWait is how long it waits for a place at the model.
	probeWait = 2 * time.Second
	// probeTokens is about what it takes.
	probeTokens = 50
)

// smallTime is how long one small question may take: as long as one about a finding,
// which its connection ends itself. A slow model must not look like none.
func smallTime(p llm.Provider) time.Duration { return max(llm.AnswerTime(p), probeTime) }

// AnswersForCheck asks the organization's connection the small question of a
// connection test. It holds no finding data, takes a place at the model like
// work nobody watches, and counts for the budget. A model that was unloaded while
// nobody used it can need longer to load than a question may take: without an
// answer in time it is asked once more at once, while it is still loaded.
func (s *AITriageService) AnswersForCheck(ctx context.Context, tenantID shared.ID) (aicheck.Tried, error) {
	said, late, err := s.smallQuestion(ctx, tenantID)
	if late && err == nil {
		said, _, err = s.smallQuestion(ctx, tenantID)
	}
	return said, err
}

func (s *AITriageService) smallQuestion(ctx context.Context, tenantID shared.ID) (said aicheck.Tried, late bool, err error) {
	a, err := s.readyToAsk(ctx, tenantID)
	if err != nil {
		return said, false, err
	}
	if s.budget != nil {
		if err := s.budget.Check(ctx, tenantID, a.settings.Payer(), probeTokens, false); errors.Is(err, ErrBudgetExceeded) {
			return said, false, nil
		} else if err != nil {
			return said, false, err
		}
	}
	provider, err := s.llmFactory.CreateProviderForTenant(tenantID.String(), a.settings)
	if err != nil {
		return aicheck.Tried{Known: !errors.Is(err, llm.ErrConnectionChanged)}, false, nil //nolint:nilerr // the check itself says what is wrong with it
	}
	call, done := context.WithTimeout(llm.Background(ctx, probeWait), smallTime(provider))
	defer done()
	res, err := provider.Complete(call, llm.TestRequest())
	s.recordTokens(ctx, tenantID, a.settings.Payer(), res)
	if ctx.Err() != nil { // the server stops
		return said, false, ctx.Err()
	}
	var wait *llm.WaitError
	held := errors.As(err, &wait)
	switch {
	case err == nil, errors.Is(err, llm.ErrInvalidResponse): // whatever it wrote, it was there
		return aicheck.Tried{Answered: true, Known: true}, false, nil
	case errors.Is(err, llm.ErrUnavailable):
		return aicheck.Tried{Away: true, Known: !held}, false, nil
	case held, errors.Is(err, llm.ErrRateLimited), errors.Is(err, llm.ErrConnectionChanged):
		return said, false, nil
	case errors.Is(call.Err(), context.DeadlineExceeded), errors.Is(err, llm.ErrTimeout):
		return aicheck.Tried{Away: true, Known: true}, true, nil
	}
	return aicheck.Tried{Known: true, KeyRefused: errors.Is(err, llm.ErrAuthFailed) || errors.Is(err, llm.ErrAccessDenied)}, false, nil
}

// Month is what the organization can still use of its month; nil without a limit.
// On its own key that is its own stop.
func (s *AITriageService) Month(ctx context.Context, tenantID shared.ID) (*aicheck.Month, error) {
	if s.budget == nil {
		return nil, nil
	}
	settings, err := s.loadAISettings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	own := settings.Payer() == tenant.AIPayerOrganization
	if !own && !s.budget.Enabled() {
		return nil, nil
	}
	st, err := s.budget.Status(ctx, tenantID)
	if err != nil || st == nil {
		return nil, err
	}
	switch {
	case own && st.OwnLimit > 0:
		return &aicheck.Month{Left: max(st.OwnLimit-st.OwnUsed, 0), RenewsAt: st.PeriodEnd, Own: true}, nil
	case !own && st.Limit > 0:
		return &aicheck.Month{Left: max(st.BlockAt-st.Used, 0), RenewsAt: st.PeriodEnd}, nil
	}
	return nil, nil
}

// savedAt is when the connection was last saved, with its key.
func (s *AITriageService) savedAt(ctx context.Context, set tenant.AISettings) (at time.Time, err error) {
	if set.Connection().ID != tenant.AIConnectionOwn {
		if s.platformAI == nil {
			return at, nil
		}
		return s.platformAI.SavedAt(ctx)
	}
	if set.UpdatedAt != nil {
		at = *set.UpdatedAt
	}
	return at, nil
}

// fingerprint changes with everything a trial was made with: where the questions
// go, which model answers there and what it may get. Speed and the key are none
// of it.
func (s *AITriageService) fingerprint(ctx context.Context, tenantID shared.ID, set tenant.AISettings, p llm.Provider, useCase aidom.UseCaseSetting) (string, error) {
	c := set.Connection()
	parts := []string{string(c.ID), string(c.Provider), c.BaseURL, c.Model, c.Mark, p.Name(), p.Model(), string(useCase.Ceiling)}
	switch {
	case c.ID == tenant.AIConnectionOwn:
		// SECURITY: the headers are encrypted here, and the result is a hash.
		parts = append(parts, set.SignIn, set.HeadersEnc, set.CAPEM)
	case s.platformAI != nil:
		to, err := s.platformAI.Destination(ctx)
		if err != nil {
			return "", err
		}
		parts = append(parts, to)
	}
	if s.evidence != nil {
		ceiling, err := aipolicy.ParseClass(string(useCase.Ceiling))
		if err != nil {
			return "", err
		}
		sends, err := s.evidence.Sends(ctx, tenantID, c, ceiling)
		if err != nil {
			return "", err
		}
		if sends {
			parts = append(parts, "evidence")
		}
	}
	return hashOf(parts...), nil
}
