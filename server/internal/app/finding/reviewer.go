package finding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pentesttext"
)

// The reviewer of a finding: who decides whether it is real and whether the
// fix holds (docs/specs/reviewer-and-fixer.md). Every change of the place goes
// through MoveReviewers, which writes the timeline entry with it.

// reviewerRepo is implemented by *postgres.FindingRepository.
type reviewerRepo interface {
	FindingPeople(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingPeople, error)
	FindingPeopleSteps(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingPeople, error)
	FindingVerifiersAmong(ctx context.Context, tenantID shared.ID, userIDs []shared.ID) (map[shared.ID]bool, error)
	MoveReviewers(ctx context.Context, tenantID shared.ID, moves []vulnerability.ReviewerMove, to *shared.ID, by shared.ID, reason string) ([]shared.ID, error)
}

var errNoReviewerRepo = errors.New("the finding store keeps no reviewer")

// errReviewerRight: changing somebody else's place needs findings:assign too.
var errReviewerRight = fmt.Errorf("%w: giving or taking somebody's place needs findings:verify and findings:assign", shared.ErrForbidden)

// ReviewerChange is what one act does to the reviewer's place.
type ReviewerChange struct {
	// To gets the place; nil frees it.
	To *shared.ID
	By shared.ID
	// Replace says that a place somebody has is taken on purpose.
	Replace bool
	// MayVerify and MayAssign are the rights of By now.
	MayVerify, MayAssign bool
	// BulkLimit says how a change of many counts; one finding never does.
	BulkLimit
	// matched says that a filter read as By chose the findings: a pentest
	// finding among them is one that By sees, and is left out as such.
	matched bool
}

// FindingPeople says who checks each of findings, whose AI works on it and who
// made the last triage decision, in one statement for the page (the list reads
// them with its other facts, ListFindingsWithFactsBySpec).
// findings come from a read as the caller; nothing here widens what they see.
func (s *VulnerabilityService) FindingPeople(ctx context.Context, tenantID string, findings []*vulnerability.Finding) (map[shared.ID]vulnerability.FindingPeople, error) {
	repo, ok := s.findingRepo.(reviewerRepo)
	if !ok || len(findings) == 0 {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	return repo.FindingPeople(ctx, tid, findingIDsOf(findings))
}

// FindingPeopleOf is FindingPeople for one finding, with who took each step
// since the last reopen, and checks as well whether its reviewer can still open
// it, which a list does not.
func (s *VulnerabilityService) FindingPeopleOf(ctx context.Context, f *vulnerability.Finding) (vulnerability.FindingPeople, error) {
	repo, ok := s.findingRepo.(reviewerRepo)
	if !ok {
		return vulnerability.FindingPeople{}, nil
	}
	all, err := repo.FindingPeopleSteps(ctx, f.TenantID(), []shared.ID{f.ID()})
	if err != nil {
		return vulnerability.FindingPeople{}, err
	}
	p := all[f.ID()]
	if p.Reviewer != nil && p.Reviewer.Able {
		may, err := s.mayOpen(ctx, f.TenantID(), p.Reviewer.UserID, []*vulnerability.Finding{f})
		if err != nil {
			return vulnerability.FindingPeople{}, err
		}
		p.Reviewer.Able = may(f)
	}
	return p, nil
}

func findingIDsOf(findings []*vulnerability.Finding) []shared.ID {
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID())
	}
	return ids
}

// mayOpen says which of findings the person could open on their own account:
// userMayReadFinding for many, pentest findings left out (they have no
// reviewer here). Being the assignee does not count.
func (s *VulnerabilityService) mayOpen(ctx context.Context, tenantID, userID shared.ID, findings []*vulnerability.Finding) (func(*vulnerability.Finding) bool, error) {
	if s.dataScope == nil {
		return func(f *vulnerability.Finding) bool { return !isPentest(f) }, nil
	}
	scope, err := s.dataScope.ForUser(ctx, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("read the person's data: %w", err)
	}
	assets := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		assets = append(assets, f.AssetID())
	}
	in, err := s.dataScope.Filter(ctx, scope, assets)
	if err != nil {
		return nil, fmt.Errorf("read the person's data: %w", err)
	}
	return func(f *vulnerability.Finding) bool { return !isPentest(f) && in(f.AssetID()) }, nil
}

// reviewerPlan is what is known before any place changes: who has each place
// and whether the new person may have it.
type reviewerPlan struct {
	repo   reviewerRepo
	people map[shared.ID]vulnerability.FindingPeople
	// open says that the new person may check that finding.
	open func(*vulnerability.Finding) bool
	// currentOpen, per person in a place: whether they can still open it.
	currentOpen map[shared.ID]func(*vulnerability.Finding) bool
}

// mayGive says that By may put To in a place that is free.
func (c ReviewerChange) mayGive() bool {
	return c.To == nil || (c.MayVerify && (*c.To == c.By || c.MayAssign))
}

func (s *VulnerabilityService) planReviewer(ctx context.Context, tenantID shared.ID, c ReviewerChange, findings []*vulnerability.Finding) (*reviewerPlan, error) {
	repo, ok := s.findingRepo.(reviewerRepo)
	if !ok {
		return nil, errNoReviewerRepo
	}
	p := &reviewerPlan{repo: repo, open: func(*vulnerability.Finding) bool { return true }, currentOpen: map[shared.ID]func(*vulnerability.Finding) bool{}}
	// Before anything about the person is looked at: a refusal must not tell.
	if !c.mayGive() {
		return nil, errReviewerRight
	}
	err := s.assertReviewer(ctx, tenantID, c.To)
	if err != nil {
		return nil, err
	}
	if c.To != nil {
		if p.open, err = s.mayOpen(ctx, tenantID, *c.To, findings); err != nil {
			return nil, err
		}
	}
	if p.people, err = repo.FindingPeople(ctx, tenantID, findingIDsOf(findings)); err != nil {
		return nil, err
	}
	for _, f := range findings {
		r := p.people[f.ID()].Reviewer
		if r == nil || !r.Able || p.currentOpen[r.UserID] != nil {
			continue
		}
		if p.currentOpen[r.UserID], err = s.mayOpen(ctx, tenantID, r.UserID, findings); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// assertReviewer refuses a person who may not check any finding of the
// organization; nil is nobody.
func (s *VulnerabilityService) assertReviewer(ctx context.Context, tenantID shared.ID, to *shared.ID) error {
	if to == nil {
		return nil
	}
	repo, ok := s.findingRepo.(reviewerRepo)
	if !ok {
		return errNoReviewerRepo
	}
	able, err := repo.FindingVerifiersAmong(ctx, tenantID, []shared.ID{*to})
	if err != nil {
		return err
	}
	ai, err := s.isAIAgent(ctx, tenantID, *to)
	if err != nil {
		return err
	}
	if !able[*to] || ai {
		return vulnerability.ErrReviewerNotPossible
	}
	return nil
}

// step decides one finding: the move to make, nil when nothing changes, or why
// it is refused.
func (p *reviewerPlan) step(c ReviewerChange, f *vulnerability.Finding) (*vulnerability.ReviewerMove, error) {
	if isPentest(f) {
		return nil, vulnerability.ErrReviewerPentest
	}
	cur := p.people[f.ID()].Reviewer
	move := &vulnerability.ReviewerMove{FindingID: f.ID()}
	if cur != nil {
		move.From = &cur.UserID
	}
	if c.To == nil && cur == nil {
		return nil, nil
	}
	// Anybody lets go of their own place, whatever they may do now.
	if c.To == nil && cur.UserID == c.By {
		return move, nil
	}
	if !c.MayVerify { // with a person named, planReviewer has asked already
		return nil, errReviewerRight
	}
	if !p.open(f) {
		return nil, vulnerability.ErrReviewerNotPossible
	}
	if cur != nil && c.To != nil && cur.UserID == *c.To {
		return nil, nil
	}
	taken := cur != nil && cur.UserID != c.By && cur.Able && p.currentOpen[cur.UserID](f)
	switch {
	case taken && c.To == nil && !c.MayAssign:
		return nil, errReviewerRight
	case taken && c.To != nil && (!c.Replace || !c.MayAssign):
		return nil, vulnerability.ReviewerTakenError(cur.Name)
	}
	return move, nil
}

// SetReviewer gives the reviewer's place of one finding to a person or frees
// it. The caller must be able to open the finding (not found otherwise).
//
// Somebody may be faster between the reading and the writing. A place that is
// free by then is tried once more from the new state, every rule asked again;
// a place somebody else got is a conflict, also with Replace: the caller meant
// the person they saw.
func (s *VulnerabilityService) SetReviewer(ctx context.Context, tenantID, findingID string, c ReviewerChange) (*vulnerability.Finding, error) {
	for again := false; ; again = true {
		f, err := s.reviewableFinding(ctx, tenantID, findingID)
		if err != nil {
			return nil, err
		}
		one := []*vulnerability.Finding{f}
		plan, err := s.planReviewer(ctx, f.TenantID(), c, one)
		if err != nil {
			return nil, err
		}
		move, err := plan.step(c, f)
		if err != nil || move == nil {
			return f, err
		}
		moved, err := plan.repo.MoveReviewers(ctx, f.TenantID(), []vulnerability.ReviewerMove{*move}, c.To, c.By, "")
		if err != nil {
			return nil, err
		}
		if len(moved) > 0 {
			s.auditReviewers(ctx, c.By, c.To, "", plan.people, one)
			act := &assignedAct{}
			act.add(one)
			s.tellReviewer(ctx, c, act)
			return f, nil
		}
		now, err := plan.repo.FindingPeople(ctx, f.TenantID(), moveIDs(move))
		if err != nil {
			return nil, err
		}
		r := now[f.ID()].Reviewer
		switch {
		case r != nil && (c.To == nil || r.UserID != *c.To):
			return nil, vulnerability.ReviewerTakenError(r.Name)
		case r != nil || c.To == nil: // it already is as asked
			return f, nil
		case again:
			return nil, vulnerability.ErrReviewerMoved
		}
	}
}

func moveIDs(m *vulnerability.ReviewerMove) []shared.ID { return []shared.ID{m.FindingID} }

// reviewableFinding reads a finding the caller can open; a pentest finding is
// refused with its reason, after that check.
func (s *VulnerabilityService) reviewableFinding(ctx context.Context, tenantID, findingID string) (*vulnerability.Finding, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	id, err := shared.IDFromString(findingID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if err := s.AssertFindingAccess(ctx, tid, id); err != nil {
		return nil, err
	}
	f, err := s.findingRepo.GetByID(ctx, tid, id)
	if err != nil {
		return nil, err
	}
	if isPentest(f) {
		return nil, vulnerability.ErrReviewerPentest
	}
	return f, nil
}

// reviewerChunk is how many findings one statement of a bulk change touches.
const reviewerChunk = 500

// MaxBulkReviewer is how many chosen findings one request changes; more go by
// filter, where they run in the background (BulkByFilter).
const MaxBulkReviewer = 1000

// BulkSetReviewer is SetReviewer for many findings: those that do not allow it
// are left out with the reason, the new reviewer is told once.
//
// It counts against BulkGuard like an assignment (c.BulkLimit).
func (s *VulnerabilityService) BulkSetReviewer(ctx context.Context, tenantID string, findingIDs []string, c ReviewerChange) (*BulkUpdateResult, error) {
	act := &assignedAct{}
	res, err := s.bulkSetReviewer(ctx, tenantID, findingIDs, c, act)
	s.tellReviewer(context.WithoutCancel(ctx), c, act)
	return res, err
}

func (s *VulnerabilityService) bulkSetReviewer(ctx context.Context, tenantID string, findingIDs []string, c ReviewerChange, act *assignedAct) (*BulkUpdateResult, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	ids := make([]shared.ID, 0, len(findingIDs))
	seen := make(map[shared.ID]bool, len(findingIDs))
	for _, raw := range findingIDs {
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	// A refused person uses nothing of the organization's budget.
	if !c.mayGive() {
		return nil, errReviewerRight
	}
	if err := s.checkBulkLimit(ctx, tenantID, len(ids), c.BulkLimit); err != nil {
		return nil, err
	}
	res := &BulkUpdateResult{}
	for chunk := range slices.Chunk(ids, reviewerChunk) {
		if err := s.setReviewerChunk(ctx, tid, chunk, c, act, res); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (s *VulnerabilityService) setReviewerChunk(ctx context.Context, tid shared.ID, ids []shared.ID, c ReviewerChange, act *assignedAct, res *BulkUpdateResult) error {
	findings, err := s.openFindings(ctx, tid, ids, c.matched)
	if err != nil {
		return err
	}
	found := make(map[shared.ID]*vulnerability.Finding, len(findings))
	for _, f := range findings {
		found[f.ID()] = f
	}
	plan, err := s.planReviewer(ctx, tid, c, findings)
	if err != nil {
		return err
	}
	moves := make([]vulnerability.ReviewerMove, 0, len(ids))
	for _, id := range ids {
		f := found[id]
		if f == nil {
			res.skip(id.String(), RefusalNotFound, "finding not found")
			continue
		}
		move, err := plan.step(c, f)
		switch {
		case err != nil:
			code := reviewerSkipCode(err)
			res.skip(id.String(), code, reviewerSkipReason(err))
			if code == BulkReviewerTaken {
				res.Rows[len(res.Rows)-1].Person = plan.people[id].Reviewer.Name
			}
		case move == nil:
			res.skip(id.String(), BulkNothingToChange, "nothing to change")
		default:
			moves = append(moves, *move)
		}
	}
	movedIDs, err := plan.repo.MoveReviewers(ctx, tid, moves, c.To, c.By, "")
	if err != nil {
		return err
	}
	moved := make([]*vulnerability.Finding, 0, len(movedIDs))
	done := make(map[shared.ID]bool, len(movedIDs))
	for _, id := range movedIDs {
		done[id] = true
		moved = append(moved, found[id])
	}
	for _, m := range moves {
		if !done[m.FindingID] {
			res.skip(m.FindingID.String(), RefusalChanged, "somebody else took it meanwhile")
		}
	}
	res.Updated += len(moved)
	s.auditReviewers(ctx, c.By, c.To, "", plan.people, moved)
	act.add(moved)
	return nil
}

func reviewerSkipCode(err error) string {
	switch {
	case errors.Is(err, shared.ErrConflict):
		return BulkReviewerTaken
	case errors.Is(err, errReviewerRight):
		return RefusalMissingPermission
	case errors.Is(err, vulnerability.ErrReviewerNotPossible):
		return BulkPersonNotPossible
	case errors.Is(err, vulnerability.ErrReviewerPentest):
		return BulkPentestManaged
	}
	return RefusalNotAllowed
}

// reviewerSkipReason is the sentence without the class of the error.
func reviewerSkipReason(err error) string {
	var de *shared.DomainError
	if errors.As(err, &de) {
		return de.Message
	}
	msg := err.Error()
	for _, class := range []error{shared.ErrValidation, shared.ErrForbidden} {
		msg = strings.TrimPrefix(msg, class.Error()+": ")
	}
	return msg
}

// openFindings reads those of ids the request's caller can open; a pentest
// finding only when the caller is known to see it, else it is as if it were
// not there.
func (s *VulnerabilityService) openFindings(ctx context.Context, tid shared.ID, ids []shared.ID, seesPentest bool) ([]*vulnerability.Finding, error) {
	findings, err := s.findingRepo.GetByIDs(ctx, tid, ids)
	if err != nil {
		return nil, err
	}
	if s.dataScope == nil {
		return findings, nil
	}
	scope, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return nil, err
	}
	in, err := s.dataScope.FilterFindings(ctx, scope, ids)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(findings, func(f *vulnerability.Finding) bool { return !in(f.ID()) || isPentest(f) && !seesPentest }), nil
}

// auditReviewers writes one audit entry for each finding whose place changed.
// All of findings are of one organization.
func (s *VulnerabilityService) auditReviewers(ctx context.Context, by shared.ID, to *shared.ID, reason string,
	before map[shared.ID]vulnerability.FindingPeople, findings []*vulnerability.Finding,
) {
	if s.auditService == nil || len(findings) == 0 {
		return
	}
	events := make([]audit.AuditEvent, 0, len(findings))
	action, msg, now := auditdom.ActionFindingReviewerCleared, "Finding has no reviewer now", ""
	if to != nil {
		action, msg, now = auditdom.ActionFindingReviewerSet, "Finding reviewer set", to.String()
	}
	for _, f := range findings {
		old := ""
		if r := before[f.ID()].Reviewer; r != nil {
			old = r.UserID.String()
		}
		event := audit.NewSuccessEvent(action, auditdom.ResourceTypeFinding, f.ID().String()).
			WithResourceName(f.Title()).
			WithMessage(msg).
			WithChanges(auditdom.NewChanges().Set("reviewer_id", old, now)).
			WithMetadata("asset_id", f.AssetID().String()).
			WithSeverity(auditdom.SeverityMedium)
		if reason != "" {
			event = event.WithMetadata("reason", reason)
		}
		events = append(events, event)
	}
	actx := audit.AuditContext{TenantID: findings[0].TenantID().String(), ActorID: by.String()}
	errs := s.logEvents(ctx, actx, events)
	for i, f := range findings {
		if err := errs[i]; err != nil {
			s.logger.Warn("failed to audit finding reviewer", "finding_id", f.ID().String(), "error", err)
		}
	}
}

// logEvents writes the audit entries of one act in one organization, together
// where the audit trail can.
func (s *VulnerabilityService) logEvents(ctx context.Context, actx audit.AuditContext, events []audit.AuditEvent) []error {
	if b, ok := s.auditService.(auditBatcher); ok {
		return b.LogEvents(ctx, actx, events)
	}
	errs := make([]error, len(events))
	for i, e := range events {
		errs[i] = s.auditService.LogEvent(ctx, actx, e)
	}
	return errs
}

// tellReviewer tells the new reviewer once for the whole act, never about what
// they took themselves.
func (s *VulnerabilityService) tellReviewer(ctx context.Context, c ReviewerChange, act *assignedAct) {
	if act.count == 0 || c.To == nil || *c.To == c.By || s.userNotificationService == nil {
		return
	}
	n := notification.NotificationParams{
		TenantID: act.first.TenantID(), Audience: notification.AudienceUser, AudienceID: c.To,
		NotificationType: notification.TypeFindingAssigned, Severity: act.highest.String(),
		Title: "You check a finding: " + act.first.Title(), Body: pentesttext.Message(act.first),
		Message:      notification.Msg("finding.reviewer", "finding", act.first.Title(), "message", pentesttext.Message(act.first)),
		ResourceType: auditdom.ResourceTypeFinding.String(), URL: "/findings/" + act.first.ID().String(), ActorID: &c.By,
	}
	if act.count == 1 {
		id := act.first.ID()
		n.ResourceID = &id
	} else {
		n.Title, n.Body = fmt.Sprintf("You check %d findings", act.count), act.first.Title()
		n.Message = notification.Msg("finding.reviewer_many", "count", act.count, "finding", act.first.Title())
		n.URL = "/findings?reviewer=me"
	}
	if err := s.userNotificationService.Notify(ctx, n); err != nil {
		s.logger.Warn("failed to notify reviewer", "error", err, "user_id", c.To.String())
	}
}

// firstDecision fills the empty reviewer's place of findings a person has just
// decided on, when that person may check them. Best effort: the decision
// stands whatever happens here.
func (s *VulnerabilityService) firstDecision(ctx context.Context, tenantID shared.ID, actorID string, findings []*vulnerability.Finding) {
	repo, ok := s.findingRepo.(reviewerRepo)
	by := person(actorID)
	if !ok || by == nil || by.IsZero() || len(findings) == 0 || !personLooked(ctx) {
		return
	}
	if err := s.fillReviewer(ctx, repo, tenantID, *by, findings); err != nil {
		s.logger.Warn("reviewer: first decision not kept", "count", len(findings), "error", logger.SanitizeError(err))
	}
}

type withoutAskingKey struct{}

// WithoutAsking marks changes an application makes by its person's standing
// permission, without a press for these findings. They are the person's
// decisions, but nobody looked, so they fill no reviewer's place.
func WithoutAsking(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutAskingKey{}, true)
}

// MadeWithoutAsking reports whether ctx carries WithoutAsking.
func MadeWithoutAsking(ctx context.Context) bool {
	unasked, _ := ctx.Value(withoutAskingKey{}).(bool)
	return unasked
}

// personLooked reports whether a person decided about these findings: in the
// console, or by a press for what their application prepared. An API key acts
// by itself too.
func personLooked(ctx context.Context) bool {
	l, _ := vialabel.From(ctx)
	return !MadeWithoutAsking(ctx) && l.Kind != vialabel.KindAPIKey
}

func (s *VulnerabilityService) fillReviewer(ctx context.Context, repo reviewerRepo, tenantID, by shared.ID, findings []*vulnerability.Finding) error {
	able, err := repo.FindingVerifiersAmong(ctx, tenantID, []shared.ID{by})
	if err != nil || !able[by] {
		return err
	}
	if ai, err := s.isAIAgent(ctx, tenantID, by); err != nil || ai {
		return err
	}
	open, err := s.mayOpen(ctx, tenantID, by, findings)
	if err != nil {
		return err
	}
	byID := make(map[shared.ID]*vulnerability.Finding, len(findings))
	moves := make([]vulnerability.ReviewerMove, 0, len(findings))
	for _, f := range findings {
		if open(f) && byID[f.ID()] == nil {
			byID[f.ID()] = f
			moves = append(moves, vulnerability.ReviewerMove{FindingID: f.ID()})
		}
	}
	for chunk := range slices.Chunk(moves, reviewerChunk) {
		ids, err := repo.MoveReviewers(ctx, tenantID, chunk, &by, by, vulnerability.ReviewerFirstDecision)
		if err != nil {
			return err
		}
		moved := make([]*vulnerability.Finding, 0, len(ids))
		for _, id := range ids {
			moved = append(moved, byID[id])
		}
		s.auditReviewers(ctx, by, &by, vulnerability.ReviewerFirstDecision, nil, moved)
	}
	return nil
}

// firstDecisionOn is firstDecision for findings known by their ids.
func (s *VulnerabilityService) firstDecisionOn(ctx context.Context, tenantID shared.ID, actorID string, ids ...shared.ID) {
	if _, ok := s.findingRepo.(reviewerRepo); !ok || len(ids) == 0 {
		return
	}
	findings, err := s.findingRepo.GetByIDs(ctx, tenantID, ids)
	if err != nil {
		s.logger.Warn("reviewer: read decided findings", "count", len(ids), "error", logger.SanitizeError(err))
		return
	}
	s.firstDecision(ctx, tenantID, actorID, findings)
}

// checksFinding reports whether a move of the status is a decision of the one
// who checks: is it real, does the fix hold.
func checksFinding(from, to vulnerability.FindingStatus) bool {
	working := from == vulnerability.FindingStatusConfirmed || from == vulnerability.FindingStatusInProgress
	switch to {
	case vulnerability.FindingStatusFalsePositive, vulnerability.FindingStatusAccepted, vulnerability.FindingStatusDuplicate:
		return true
	case vulnerability.FindingStatusConfirmed:
		return !working
	case vulnerability.FindingStatusResolved, vulnerability.FindingStatusInProgress:
		return from == vulnerability.FindingStatusFixApplied
	}
	return false
}

// PossibleReviewers lists who could be given the finding's place, by name.
func (s *VulnerabilityService) PossibleReviewers(ctx context.Context, tenantID, findingID, query string, limit int) ([]AssignableMember, error) {
	f, err := s.reviewableFinding(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	repo, ok := s.findingRepo.(reviewerRepo)
	if !ok || s.memberSearcher == nil {
		return nil, errNoReviewerRepo
	}
	if limit <= 0 || limit > assignableMaxResults {
		limit = assignableMaxResults
	}
	found, err := s.memberSearcher.SearchMembersWithUserInfo(ctx, f.TenantID(), tenantdom.MemberSearchFilters{
		Search: strings.TrimSpace(query), SearchNameOnly: true, Status: "active", Limit: assignablePool,
	})
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	ids := make([]shared.ID, 0, len(found.Members))
	for _, m := range found.Members {
		ids = append(ids, m.UserID)
	}
	able, err := repo.FindingVerifiersAmong(ctx, f.TenantID(), ids)
	if err != nil {
		return nil, err
	}
	out := make([]AssignableMember, 0)
	for _, m := range found.Members {
		if len(out) >= limit {
			break
		}
		if !able[m.UserID] {
			continue
		}
		may, err := s.userMayReadFinding(ctx, f, m.UserID)
		if err != nil {
			return nil, err
		}
		ai, err := s.isAIAgent(ctx, f.TenantID(), m.UserID)
		if err != nil {
			return nil, err
		}
		if may && !ai {
			out = append(out, AssignableMember{UserID: m.UserID, Name: m.Name, AvatarURL: m.AvatarURL, Role: string(m.Role)})
		}
	}
	return out, nil
}

// ReviewerCounts are the numbers beside the reviewer filter.
type ReviewerCounts struct{ Mine, Nobody, TriagedByMe int64 }

// CountReviewers counts, as the caller and under the list's other conditions,
// what they check, what nobody checks and what they decided last.
func (s *VulnerabilityService) CountReviewers(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (*ReviewerCounts, error) {
	repo, ok := s.findingRepo.(findingFacetRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	if spec == nil {
		spec = &filterspec.Spec{}
	}
	base := spec
	for _, field := range []string{"reviewer", "reviewer_id", "triaged_by", "triaged_by_id"} {
		base = base.Without(field)
	}
	is := func(field, value string) *filterspec.Spec {
		return &filterspec.Spec{Root: &filterspec.Node{Leaf: &filterspec.Leaf{Field: field, Op: filterspec.OpEq, Values: []any{value}}}}
	}
	where, preds, err := filterspec.CompileFacets(vulnerability.WithFindingDefaults(base),
		[]*filterspec.Spec{is("reviewer", "me"), is("reviewer", "nobody"), is("triaged_by", "me")}, vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}
	n, err := repo.CountFacetsWhere(ctx, withAITLP(where, c.PentestAIAllowTLP), preds)
	if err != nil {
		return nil, err
	}
	return &ReviewerCounts{Mine: n[0], Nobody: n[1], TriagedByMe: n[2]}, nil
}
