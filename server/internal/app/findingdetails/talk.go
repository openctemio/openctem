package findingdetails

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// What people wrote and did on a finding: comments and history.

const (
	PartComments Part = "comments"
	PartHistory  Part = "history"

	// MaxTalk is how many comments, and how many steps, come of one finding.
	MaxTalk = 20
	// MaxComment is the longest comment, in characters.
	MaxComment = 1000

	// ReasonMore: there are older ones than those sent.
	ReasonMore Reason = "more"
)

// Comments reads the newest comments of findings: those for the organization
// only when connection wrote them, and without a word about the others.
type Comments interface {
	NewestComments(ctx context.Context, tenantID shared.ID, findings []shared.ID, connection shared.ID, limit int) (map[shared.ID]vulnerability.NewestComments, error)
	// Comment is one of them under the same rule, nil when it is not.
	Comment(ctx context.Context, tenantID, finding, comment, connection shared.ID) (*vulnerability.CommentNote, error)
}

// CommentText is one comment of f as Read gives the comments: "" when it may
// not leave, or connection may not read it. The caller has checked that the
// person may read f and that its details may leave.
func (s *Service) CommentText(ctx context.Context, f *vulnerability.Finding, comment, connection shared.ID) (text string, author shared.ID, suspicious bool, err error) {
	if s.comments == nil || !Shared(f) || leakedSecret(f) && !recognizable(f) {
		return "", shared.ID{}, false, nil
	}
	n, err := s.comments.Comment(ctx, f.TenantID(), f.ID(), comment, connection)
	if err != nil || n == nil {
		return "", shared.ID{}, false, err
	}
	b := newBuilder(f)
	name := string(PartComments)
	text = b.short(name, b.cleaned(name, n.Content), MaxComment)
	return text, n.AuthorID, len(b.d.Suspicious) > 0, nil
}

// Steps reads the newest steps of the history of findings.
type Steps interface {
	NewestSteps(ctx context.Context, tenantID shared.ID, findings []shared.ID, types []vulnerability.ActivityType, limit int) (map[shared.ID]vulnerability.NewestSteps, error)
}

// Comment is one comment without the name of its author.
type Comment struct {
	At time.Time `json:"at"`
	// By tells the authors of one finding apart: person 1, person 2.
	By string `json:"by"`
	// ThroughApplication: written through an AI application, an AI agent or an API key.
	ThroughApplication bool `json:"through_agent,omitempty"`
	// Own: written through the connection that reads it.
	Own     bool   `json:"own,omitempty"`
	Content string `json:"content"`
}

// Step is one step of the history. From and To are statuses or severities.
type Step struct {
	At                 time.Time `json:"at"`
	What               string    `json:"what"`
	From               string    `json:"from,omitempty"`
	To                 string    `json:"to,omitempty"`
	By                 string    `json:"by"`
	ThroughApplication bool      `json:"through_agent,omitempty"`
}

// stepTypes are the steps an application may read. A type that is not here
// does not come: what a new one may hold is decided, not inherited.
var stepTypes = []vulnerability.ActivityType{
	vulnerability.ActivityCreated, vulnerability.ActivityStatusChanged, vulnerability.ActivitySeverityChanged,
	vulnerability.ActivityResolved, vulnerability.ActivityReopened, vulnerability.ActivityVerified,
	vulnerability.ActivityAssigned, vulnerability.ActivityUnassigned,
	vulnerability.ActivityFalsePositiveMarked, vulnerability.ActivityDuplicateMarked, vulnerability.ActivityDuplicateUnmarked,
	vulnerability.ActivityAcceptanceExpired, vulnerability.ActivityAutoResolved, vulnerability.ActivityAutoReopened,
	vulnerability.ActivityApprovalRequested, vulnerability.ActivityApprovalApproved, vulnerability.ActivityApprovalRejected, vulnerability.ActivityApprovalCanceled,
	vulnerability.ActivityRetestRequested, vulnerability.ActivityRetestCompleted,
	vulnerability.ActivityAITriage, vulnerability.ActivitySLABreach,
}

// ChangeTypes are the kinds of change an application may be told of: the steps
// and a new comment.
func ChangeTypes() []vulnerability.ActivityType {
	return append(slices.Clone(stepTypes), vulnerability.ActivityCommentAdded)
}

// talk is what was read of the comments and the history of a set.
type talk struct {
	comments map[shared.ID]vulnerability.NewestComments
	steps    map[shared.ID]vulnerability.NewestSteps
}

func (s *Service) readTalk(ctx context.Context, findings []*vulnerability.Finding, connection shared.ID, comments, history bool) (talk, error) {
	var t talk
	var commented, all []shared.ID
	var tenant shared.ID
	for _, f := range findings {
		if !Shared(f) {
			continue
		}
		tenant = f.TenantID()
		all = append(all, f.ID())
		if !leakedSecret(f) || recognizable(f) {
			commented = append(commented, f.ID())
		}
	}
	var err error
	if comments && len(commented) > 0 {
		if t.comments, err = s.comments.NewestComments(ctx, tenant, commented, connection, MaxTalk); err != nil {
			return talk{}, fmt.Errorf("finding details: %w", err)
		}
	}
	if history && len(all) > 0 {
		if t.steps, err = s.steps.NewestSteps(ctx, tenant, all, stepTypes, MaxTalk); err != nil {
			return talk{}, fmt.Errorf("finding details: %w", err)
		}
	}
	return t, nil
}

func (b *builder) comments(in vulnerability.NewestComments) {
	const name = string(PartComments)
	people := map[shared.ID]string{}
	for _, n := range in.Notes {
		if people[n.AuthorID] == "" {
			people[n.AuthorID] = fmt.Sprintf("person %d", len(people)+1)
		}
		if text := b.short(name, b.cleaned(name, n.Content), MaxComment); text != "" {
			b.d.Comments = append(b.d.Comments, Comment{At: n.CreatedAt, By: people[n.AuthorID], ThroughApplication: n.ViaApplication, Own: n.Own, Content: text})
		}
	}
	if in.Total > len(in.Notes) {
		b.d.CommentsTotal = in.Total
		b.leave(name, ReasonMore)
	}
	if in.Total == 0 {
		b.leave(name, ReasonNone)
	}
}

func (b *builder) history(in vulnerability.NewestSteps) {
	for _, s := range in.Steps {
		step := Step{At: s.CreatedAt, What: string(s.Type), By: string(s.ActorType), ThroughApplication: s.ViaApplication}
		if step.By == string(vulnerability.ActorTypeUser) {
			step.By = "person"
		}
		// Only values of the two lists: the place in the record is free text.
		step.From, step.To = status(s.OldStatus), status(s.NewStatus)
		if step.From == "" && step.To == "" {
			step.From, step.To = severity(s.OldSeverity), severity(s.NewSeverity)
		}
		b.d.History = append(b.d.History, step)
	}
	if in.Total > len(in.Steps) {
		b.d.HistoryTotal = in.Total
		b.leave(string(PartHistory), ReasonMore)
	}
	if in.Total == 0 {
		b.leave(string(PartHistory), ReasonNone)
	}
}

func status(s string) string {
	if v, err := vulnerability.ParseFindingStatus(s); err == nil {
		return string(v)
	}
	return ""
}

func severity(s string) string {
	if v, err := vulnerability.ParseSeverity(s); err == nil {
		return string(v)
	}
	return ""
}
