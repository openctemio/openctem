package aitriage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What becomes of the questions people ask (docs/specs/ai-question-results.md):
// the list of one's own, the look at an answer, the notice, and the limit of
// repeats. Nothing here changes a finding, and nothing here writes a text of the
// AI anywhere.

// InApp sends a notice to one person's bell.
type InApp interface {
	Notify(ctx context.Context, p notification.NotificationParams) error
}

// SetAnswers wires the store of what becomes of the questions. Without it there
// is no list, no notice and no limit of repeats.
func (s *AITriageService) SetAnswers(a aitriagedom.Answers) { s.answers = a }

// SetBell wires the notices to the people who asked.
func (s *AITriageService) SetBell(b InApp) { s.bell = b }

// LookView is who looked at an answer and left the finding as it is.
type LookView struct {
	// By and Name are empty when the account is gone.
	By   string    `json:"by,omitempty"`
	Name string    `json:"by_name,omitempty"`
	At   time.Time `json:"at"`
}

// LookViewOf is a stored look as people see it; nil for none.
func LookViewOf(l *aitriagedom.Look) *LookView {
	if l == nil {
		return nil
	}
	v := &LookView{Name: l.Name, At: l.At}
	if !l.Person.IsZero() {
		v.By = l.Person.String()
	}
	return v
}

// GiverView is the person the AI works for: it is their AI, and they answer for
// its work.
type GiverView struct {
	// ID is left out when the account is gone; the name stays.
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// RuleView is the automation that asked for a run.
type RuleView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// GiverViewOf is a stored giver as people see it; nil for none.
func GiverViewOf(g *aitriagedom.Giver) *GiverView {
	if g == nil {
		return nil
	}
	v := &GiverView{Name: g.Name}
	if !g.Person.IsZero() {
		v.ID = g.Person.String()
	}
	return v
}

// OwnQuestion is a question of the list, with its place while it waits.
type OwnQuestion struct {
	aitriagedom.Question
	Waiting *WaitingRun
	// Verdict and Reason are the answer in one line; both "" without an answer.
	Verdict, Reason string
}

// maxReasonLine is how much of the first reason a list shows, in characters.
const maxReasonLine = 200

// inOneLine is what a list says of an answer: the verdict and its first reason.
// The text is the model's: shown as plain text only.
func inOneLine(written string) (verdict, reason string) {
	a := answerOf(written)
	if a == nil {
		return "", ""
	}
	for _, r := range a.Reasons {
		if line := []rune(aicheck.Squeeze(r.Text)); len(line) > maxReasonLine {
			return a.Verdict, string(line[:maxReasonLine-1]) + "…"
		} else if len(line) > 0 {
			return a.Verdict, string(line)
		}
	}
	return a.Verdict, ""
}

// OwnQuestions lists what the person asked in the last days. SECURITY: a person
// sees their own questions only, and of these only the ones about findings they
// may open now.
func (s *AITriageService) OwnQuestions(ctx context.Context, tenantID string, person shared.ID, of aitriagedom.QuestionFilter) ([]OwnQuestion, aitriagedom.QuestionCounts, error) {
	var none aitriagedom.QuestionCounts
	t, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, none, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if !aitriagedom.ValidQuestionGroup(of.Group) {
		return nil, none, fmt.Errorf("%w: unknown group", shared.ErrValidation)
	}
	if s.answers == nil || person.IsZero() {
		return nil, none, nil
	}
	scope, err := s.dataScope.ResolveStrict(ctx, t)
	if err != nil {
		return nil, none, fmt.Errorf("failed to resolve data scope: %w", err)
	}
	of.Since = time.Now().UTC().AddDate(0, 0, -aitriagedom.QuestionDays)
	list, counts, err := s.answers.Questions(s.dataScope.WithFindingViewer(ctx), t, person, scope, of)
	if err != nil {
		return nil, none, err
	}
	out := make([]OwnQuestion, len(list))
	for i, q := range list {
		out[i].Question = q
		out[i].Verdict, out[i].Reason = inOneLine(q.Written)
		if q.State != aitriagedom.StateWaiting && q.State != aitriagedom.StateOnHold {
			continue
		}
		if out[i].Waiting, err = s.waitingRun(ctx, t, person, q.Finding); err != nil {
			s.logger.Warn("AI triage: place in the queue not read", "error", err)
		}
	}
	return out, counts, nil
}

// LookAt records that a person looked at an answer and leaves the finding as it
// is. The first look counts for everybody.
func (s *AITriageService) LookAt(ctx context.Context, tenantID, findingID, runID string, person shared.ID) (*LookView, error) {
	t, f, err := idsOf(tenantID, findingID)
	if err != nil {
		return nil, err
	}
	run, err := shared.IDFromString(runID)
	if err != nil || s.answers == nil {
		return nil, shared.ErrNotFound
	}
	if person.IsZero() {
		return nil, aitriagedom.ErrPersonNeeded
	}
	if err := s.dataScope.AssertFinding(ctx, t, f); err != nil {
		return nil, err
	}
	if err := s.dataScope.AssertAIAnswer(ctx, t, f); err != nil {
		return nil, err
	}
	look, first, err := s.answers.KeepLook(ctx, t, f, run, person)
	if err != nil {
		return nil, err
	}
	if first {
		s.logByPerson(ctx, tenantID, person, audit.ActionAITriageLooked, map[string]any{keyFindingID: findingID, keyResultID: runID})
	}
	return LookViewOf(look), nil
}

// standsWith adds where the finding stands to its latest result.
func (s *AITriageService) standsWith(ctx context.Context, tenantID, findingID shared.ID, out *TriageResultResponse) error {
	if s.answers == nil {
		return nil
	}
	a, err := s.answers.AnswerOf(ctx, tenantID, findingID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	out.State, out.NeedsLook, out.Look, out.GivenBy = string(a.State), a.NeedsLook, LookViewOf(a.Look), GiverViewOf(a.GivenBy)
	return s.nameAutomatic(ctx, tenantID, out)
}

// nameAutomatic marks the results nobody asked for, with the automation that did.
// SECURITY: whether the reader may open that automation is not known here; the
// handler leaves Rule out for everybody else.
func (s *AITriageService) nameAutomatic(ctx context.Context, tenantID shared.ID, results ...*TriageResultResponse) error {
	var (
		runs []shared.ID
		of   = map[shared.ID]*TriageResultResponse{}
	)
	for _, r := range results {
		if r.GivenBy != nil {
			continue
		}
		id, err := shared.IDFromString(r.ID)
		if err != nil {
			return err
		}
		runs, of[id] = append(runs, id), r
	}
	if len(runs) == 0 {
		return nil
	}
	automatic, err := s.answers.Automatic(ctx, tenantID, runs)
	if err != nil {
		return err
	}
	for id, rule := range automatic {
		of[id].Automatic = true
		if !rule.ID.IsZero() {
			of[id].Rule = &RuleView{ID: rule.ID.String(), Name: rule.Name}
		}
	}
	return nil
}

// keepSent stores who the run is done for and what it is asked with.
func (s *AITriageService) keepSent(ctx context.Context, r *aitriagedom.TriageResult, with aitriagedom.Settings) error {
	r.SetSettings(with)
	if s.answers == nil {
		return nil
	}
	return s.answers.KeepSent(ctx, r.TenantID(), r.ID(), with)
}

// nameGivers says on each result whose AI it was. The caller has checked that the
// reader may read the answers.
func (s *AITriageService) nameGivers(ctx context.Context, tenantID shared.ID, results ...*TriageResultResponse) error {
	if s.answers == nil || len(results) == 0 {
		return nil
	}
	runs := make([]shared.ID, len(results))
	for i, r := range results {
		id, err := shared.IDFromString(r.ID)
		if err != nil {
			return err
		}
		runs[i] = id
	}
	givers, err := s.answers.Givers(ctx, tenantID, runs)
	if err != nil {
		return err
	}
	for i, r := range results {
		if g, ok := givers[runs[i]]; ok {
			r.GivenBy = GiverViewOf(&g)
		}
	}
	return s.nameAutomatic(ctx, tenantID, results...)
}

// withGiver adds the person a run was done for to its audit entry.
func (s *AITriageService) withGiver(ctx context.Context, tenantID, resultID string, meta map[string]any) map[string]any {
	t, run, err := idsOf(tenantID, resultID)
	if s.answers == nil || err != nil {
		return meta
	}
	people, err := s.answers.Askers(context.WithoutCancel(ctx), t, run)
	if err != nil {
		s.logger.Error("AI triage: the person a run was done for was not read", "error", err, "result_id", resultID)
		return meta
	}
	if len(people) > 0 {
		meta["given_by"] = people[0].String()
	}
	return meta
}

// refusedRepeat is the answer for one finding of a selection.
const refusedRepeat = "repeat_limit"

// mayRepeat refuses to ask again what the run `last` has answered, once a day's
// repeats are used. To join a run that is there costs nothing and stays allowed.
func (s *AITriageService) mayRepeat(ctx context.Context, tenantID, person, findingID shared.ID, last string) error {
	if s.answers == nil {
		return nil
	}
	run, err := shared.IDFromString(last)
	if err != nil {
		return err
	}
	day := time.Now().UTC().Truncate(24 * time.Hour)
	n, err := s.answers.PaidRepeats(ctx, tenantID, findingID, run, day)
	if err != nil || n < aitriagedom.MaxRepeatsADay {
		return err
	}
	switch _, err := s.queue.State(ctx, tenantID, person, findingID); {
	case err == nil:
		return nil
	case !errors.Is(err, shared.ErrNotFound):
		return err
	}
	return &aitriagedom.RepeatLimitError{Limit: aitriagedom.MaxRepeatsADay, Until: day.Add(24 * time.Hour)}
}

// repeatRefused is mayRepeat for one finding of a selection; "" lets it through.
func (s *AITriageService) repeatRefused(ctx context.Context, tenantID shared.ID, person *shared.ID, findingID shared.ID, last string) string {
	var who shared.ID
	if person != nil {
		who = *person
	}
	err := s.mayRepeat(ctx, tenantID, who, findingID, last)
	var limit *aitriagedom.RepeatLimitError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &limit):
		return refusedRepeat
	}
	s.logger.Error("bulk triage: repeats not counted", "finding_id", findingID.String(), "error", err)
	return FailInternal
}

const (
	// noticeOfQuestions is the resource type of the notice; its resource is the
	// person, so that what they asked is one notice while it is unread.
	noticeOfQuestions = "ai_question"
	questionsPage     = "/ai-work"
	// noticeGrows is how long an unread notice takes in more.
	noticeGrows = aitriagedom.QuestionDays * 24 * time.Hour

	codeDone, codeLook, codeFailed = "ai_question.done", "ai_question.look", "ai_question.failed"
	codeMany, codeManyLook         = "ai_question.many", "ai_question.many_look"
	paramCount, paramLook          = "count", "look"
)

// tellAskers rings the bell of the people who asked for a run, once it has
// ended. SECURITY: with their rights of this moment, read for each of them, and
// not at all when AI is off or anything of it cannot be read. The notice names
// no finding and carries nothing the AI wrote.
func (s *AITriageService) tellAskers(ctx context.Context, tenantID, findingID, run shared.ID, failed bool) {
	if s.answers == nil || s.bell == nil || s.requesterRights == nil {
		return
	}
	ctx, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer done()
	people, err := s.answers.Askers(ctx, tenantID, run)
	if err != nil {
		s.logger.Error("AI triage: nobody told, the people who asked were not read", "error", err, "result_id", run.String())
		return
	}
	if len(people) == 0 {
		return
	}
	if why, _ := s.stoppedNow(ctx, tenantID); why == aitriagedom.NotFiledAIOff || why == aitriagedom.NotFiledUnread {
		return
	}
	stands, err := s.answers.AnswerOf(ctx, tenantID, findingID)
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			s.logger.Error("AI triage: nobody told, the answer was not read", "error", err, "result_id", run.String())
		}
		return
	}
	if stands.Hidden {
		return
	}
	for _, p := range people {
		if may, err := s.requesterRights.MayTriage(ctx, tenantID, p, findingID); err != nil || !may {
			if err != nil {
				s.logger.Error("AI triage: a person was not told, their rights were not read", "error", err, "result_id", run.String())
			}
			continue
		}
		if err := s.bell.Notify(ctx, questionNotice(tenantID, p, findingID, failed, !failed && stands.NeedsLook)); err != nil {
			s.logger.Error("AI triage: notice not sent", "error", err, "result_id", run.String())
		}
	}
}

func questionNotice(tenantID, person, findingID shared.ID, failed, look bool) notification.NotificationParams {
	code, title, body, needs := codeDone, "The AI has answered your question", "It agrees with the finding, or could not tell.", 0
	switch {
	case failed:
		code, title, body = codeFailed, "The AI could not answer", "Open the finding to see why."
	case look:
		code, body, needs = codeLook, "Its answer differs from the finding. Take a look.", 1
	}
	return notification.NotificationParams{
		TenantID: tenantID, Audience: notification.AudienceUser, AudienceID: &person, NotificationType: notification.TypeSystemAlert,
		Title: title, Body: body, Message: notification.Msg(code, paramCount, 1, paramLook, needs), Severity: notification.SeverityInfo,
		ResourceType: noticeOfQuestions, ResourceID: &person, URL: "/findings/" + findingID.String(),
		ListMerge: moreQuestions, MergeWindow: noticeGrows, MergedURL: questionsPage,
	}
}

// moreQuestions adds a notice to the unread one: the numbers grow.
func moreQuestions(existing, incoming *notification.Message) (merged *notification.Message, title, body string, err error) {
	count, look := numberOf(existing, paramCount)+numberOf(incoming, paramCount), numberOf(existing, paramLook)+numberOf(incoming, paramLook)
	if count < 2 {
		return nil, "", "", errors.New("the earlier notice was not read")
	}
	title = fmt.Sprintf("%d AI questions have ended", count)
	if look > 0 {
		return notification.Msg(codeManyLook, paramCount, count, paramLook, look), title, fmt.Sprintf("Need a look: %d.", look), nil
	}
	return notification.Msg(codeMany, paramCount, count, paramLook, 0), title, "None of them needs a look.", nil
}

// numberOf reads a number of a message; a stored one comes back as float64.
func numberOf(m *notification.Message, key string) int {
	if m == nil {
		return 0
	}
	switch n := m.Params[key].(type) {
	case int:
		return n
	case float64:
		return int(n)
	}
	return 0
}
