package finding

// Undo of the changes an application made at once for a person
// (docs/specs/ai-acts.md, "Undo"). Only the values of the record are put
// back, only where the finding still holds what the change left, and only
// with the rights the person has when the turn of the finding comes.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	// MaxUndoChanges is how many changes one call names.
	MaxUndoChanges = 200
	undoWindow     = 30 * 24 * time.Hour
	undoReason     = "Undo of a change an AI application made"
)

// The result of one change.
const (
	UndoDone        = "undone"
	UndoAlready     = "already_undone"
	UndoChanged     = "changed"
	UndoNotFound    = "not_found"
	UndoNotAllowed  = "not_allowed"
	UndoMerged      = "merged"
	UndoDeleted     = "deleted"
	UndoTooOld      = "too_old"
	UndoNotUndoable = "not_undoable"
	// UndoWaiting: the severity would go down again, and the approval policy
	// wants a second person; the change is undone when they approve.
	UndoWaiting = "waiting_for_approval"
	// UndoRequestOpen: another severity request of the finding waits.
	UndoRequestOpen   = "severity_request_open"
	undoWriteAttempts = 3
	// undoTimeout bounds a call; a started one goes on when the caller hangs
	// up, so that no half is left unsaid. Sending it again is safe.
	undoTimeout = time.Minute
)

// UndoRights is what the person holds at the moment of one change.
type UndoRights struct {
	Status, FixApply, Assign, Write bool
	// Severity: change a severity. Approve: decide alone what the approval
	// policy leaves to one person.
	Severity, Approve bool
}

// UndoInput names the changes to take back. Run limits them to one run (the
// person's route); Grant to one connection (the tool).
type UndoInput struct {
	TenantID shared.ID
	ActorID  shared.ID
	Changes  []shared.ID
	Run      shared.ID
	Grant    shared.ID
	// Rights is read before each change; the context it returns is the one
	// the change is checked and made with.
	Rights func(ctx context.Context) (context.Context, UndoRights, error)
}

// UndoResult is what happened to one change.
type UndoResult struct {
	ChangeID  string     `json:"change_id"`
	Result    string     `json:"result"`
	FindingID string     `json:"finding_id,omitempty"`
	Status    string     `json:"finding_status,omitempty"`
	ChangedBy string     `json:"changed_by,omitempty"`
	ChangedAt *time.Time `json:"changed_at,omitempty"`
	Surviving string     `json:"surviving_finding_id,omitempty"`
}

// SetAIChangeReader wires the records of the changes made at once.
func (s *VulnerabilityService) SetAIChangeReader(r vulnerability.AIChangeReader) { s.aiChanges = r }

// UndoPlan is one change that can be taken back now.
type UndoPlan struct {
	Finding *vulnerability.Finding
	Record  vulnerability.AIChangeRecord
	// Assignee is who the finding goes back to, when the change reassigned it;
	// nil: nobody.
	Assignee *shared.ID
	// Severity is what taking a severity change back does; nil when the change
	// left the severity alone.
	Severity *SeverityPlan
}

// UndoKinds says which kinds of work taking the named changes back is: moving
// findings, saying who works on them, or both.
func (s *VulnerabilityService) UndoKinds(ctx context.Context, in UndoInput) (status, assign bool, err error) {
	own, err := s.undoRecords(ctx, in)
	if err != nil {
		return false, false, err
	}
	for _, r := range own {
		who := r.TeamAdded != nil || !sameID(r.OldAssignee, r.NewAssignee)
		assign = assign || who
		status = status || movesFinding(r) || !who
	}
	return status || !assign, assign, nil
}

// movesFinding reports whether the change wrote more than who works on it.
func movesFinding(r vulnerability.AIChangeRecord) bool {
	return r.OldStatus != r.NewStatus || r.OldClosureReason != r.NewClosureReason ||
		!sameEnd(r.OldAcceptanceEnd, r.NewAcceptanceEnd) || len(r.TagsAdded)+len(r.TagsRemoved) > 0 ||
		r.ChangedSeverity()
}

// undoRecords reads the records of the input that are the caller's to take
// back, by id.
func (s *VulnerabilityService) undoRecords(ctx context.Context, in UndoInput) (map[shared.ID]vulnerability.AIChangeRecord, error) {
	if s.aiChanges == nil || in.TenantID.IsZero() || in.ActorID.IsZero() {
		return nil, fmt.Errorf("%w: change not found", shared.ErrNotFound)
	}
	if len(in.Changes) == 0 || len(in.Changes) > MaxUndoChanges {
		return nil, fmt.Errorf("%w: change_ids must name 1 to %d changes", shared.ErrValidation, MaxUndoChanges)
	}
	records, err := s.aiChanges.ListAIChanges(ctx, in.TenantID, in.Changes)
	if err != nil {
		return nil, err
	}
	own := make(map[shared.ID]vulnerability.AIChangeRecord, len(records))
	for _, r := range records {
		if r.UserID == nil || *r.UserID != in.ActorID ||
			!in.Run.IsZero() && r.RunID != in.Run || !in.Grant.IsZero() && r.GrantID != in.Grant {
			continue
		}
		own[r.ID] = r
	}
	return own, nil
}

// UndoAIChanges takes the named changes back, newest first, each on its own,
// and returns one result for each. A run that holds none of them is not found.
func (s *VulnerabilityService) UndoAIChanges(ctx context.Context, in UndoInput) ([]UndoResult, error) {
	own, err := s.undoRecords(ctx, in)
	if err != nil {
		return nil, err
	}
	if !in.Run.IsZero() && len(own) == 0 {
		return nil, fmt.Errorf("%w: change not found", shared.ErrNotFound)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), undoTimeout)
	defer cancel()
	ids := slices.Clone(in.Changes)
	slices.SortStableFunc(ids, func(a, b shared.ID) int { return own[b].CreatedAt.Compare(own[a].CreatedAt) })
	if len(ids) > 1 {
		var send func()
		ctx, send = GatherStatusNotices(ctx)
		defer send()
	}
	done := make(map[shared.ID]UndoResult, len(ids))
	for _, id := range ids {
		if _, seen := done[id]; seen {
			continue
		}
		record, ok := own[id]
		if !ok {
			done[id] = UndoResult{ChangeID: id.String(), Result: UndoNotFound}
			continue
		}
		res, err := s.undoOne(ctx, in, record)
		if err != nil {
			return nil, err
		}
		done[id] = res
	}
	out := make([]UndoResult, 0, len(done))
	for _, id := range in.Changes {
		if res, ok := done[id]; ok {
			out = append(out, res)
			delete(done, id)
		}
	}
	return out, nil
}

// PlanUndo says what taking one change back would do, without doing it. A
// result other than "" says why it cannot be done.
func (s *VulnerabilityService) PlanUndo(ctx context.Context, in UndoInput) (UndoPlan, UndoResult, error) {
	own, err := s.undoRecords(ctx, in)
	if err != nil {
		return UndoPlan{}, UndoResult{}, err
	}
	record, ok := own[in.Changes[0]]
	if !ok {
		return UndoPlan{}, UndoResult{ChangeID: in.Changes[0].String(), Result: UndoNotFound}, nil
	}
	ctx, rights, err := in.Rights(ctx)
	if err != nil {
		return UndoPlan{}, UndoResult{}, err
	}
	f, res, err := s.undoCheck(ctx, in, record, rights)
	plan := UndoPlan{Finding: f, Record: record}
	if err == nil && res.Result == "" && !sameID(record.OldAssignee, record.NewAssignee) {
		plan.Assignee, err = s.formerAssignee(ctx, in, record.OldAssignee, f)
	}
	if err == nil && res.Result == "" && record.ChangedSeverity() {
		var back severityUndo
		if back, res.Result, err = s.planSeverityUndo(ctx, in, record, f, rights); err == nil {
			plan.Severity = &back.SeverityPlan
		}
	}
	return plan, res, err
}

// undoOne takes one change back. A write that lost against another one is
// checked again, so the answer says what the finding is like now.
func (s *VulnerabilityService) undoOne(ctx context.Context, in UndoInput, record vulnerability.AIChangeRecord) (UndoResult, error) {
	itemCtx, rights, err := in.Rights(ctx)
	if err != nil {
		return UndoResult{}, err
	}
	for attempt := 1; ; attempt++ {
		f, res, err := s.undoCheck(itemCtx, in, record, rights)
		switch {
		case err != nil || res.Result != "":
		case record.ChangedSeverity():
			res.Result, err = s.undoSeverity(itemCtx, in, record, f, rights)
		default:
			err = s.undoWrite(itemCtx, in, record, f)
			res.Result, res.Status = UndoDone, f.Status().String()
		}
		switch {
		case err == nil:
		case errors.Is(err, vulnerability.ErrAlreadyUndone):
			return UndoResult{ChangeID: record.ID.String(), Result: UndoAlready, FindingID: res.FindingID}, nil
		case errors.Is(err, vulnerability.ErrUndoNotApplied) && attempt < undoWriteAttempts:
			continue
		default:
			return UndoResult{}, err
		}
		// Another undo may have committed between the read of the record and
		// the read of the finding.
		if res.Result == UndoChanged {
			now, err := s.aiChanges.ListAIChanges(itemCtx, in.TenantID, []shared.ID{record.ID})
			if err != nil {
				return UndoResult{}, err
			}
			if len(now) == 1 && now[0].UndoneAt != nil {
				return UndoResult{ChangeID: record.ID.String(), Result: UndoAlready, FindingID: res.FindingID}, nil
			}
		}
		return res, nil
	}
}

// undoCheck reads the finding and decides. The result is "" when the change
// can be taken back.
func (s *VulnerabilityService) undoCheck(ctx context.Context, in UndoInput, r vulnerability.AIChangeRecord, rights UndoRights) (*vulnerability.Finding, UndoResult, error) {
	res := UndoResult{ChangeID: r.ID.String()}
	stays := func(result string) (*vulnerability.Finding, UndoResult, error) {
		res.Result = result
		return nil, res, nil
	}
	switch {
	case r.UndoneAt != nil:
		return stays(UndoAlready)
	case time.Since(r.CreatedAt) > undoWindow:
		return stays(UndoTooOld)
	case r.FindingID == nil:
		return stays(UndoDeleted)
	}
	f, err := s.findingRepo.GetByID(ctx, in.TenantID, *r.FindingID)
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok becomes the result of this one change
		return stays(UndoNotFound)
	}
	if err != nil {
		return nil, res, err
	}
	if err := s.assertMayWorkOn(ctx, in.TenantID, f); err != nil {
		if errors.Is(err, shared.ErrNotFound) { //errmap:ok a finding out of sight is not found
			return stays(UndoNotFound)
		}
		return nil, res, err
	}
	res.FindingID, res.Status = f.ID().String(), f.Status().String()
	switch {
	case isPentest(f):
		return stays(UndoNotAllowed)
	case f.Status() == vulnerability.FindingStatusDuplicate && r.NewStatus != vulnerability.FindingStatusDuplicate:
		res.Surviving = s.survivingFinding(ctx, in.TenantID, f)
		return stays(UndoMerged)
	}
	if r.TeamAdded != nil {
		// The record was read before the list started: ask again.
		now, err := s.aiChanges.ListAIChanges(ctx, in.TenantID, []shared.ID{r.ID})
		if err != nil {
			return nil, res, err
		}
		r.TeamAssigned = len(now) == 1 && now[0].TeamAssigned
	}
	if !holdsChange(f, r) {
		res.ChangedBy, res.ChangedAt = s.lastChange(ctx, in.TenantID, f.ID(), r.CreatedAt)
		return stays(UndoChanged)
	}
	// A decision taken again on a closed finding (a new end or reason) has no
	// open status to go back to.
	if !r.OldStatus.IsOpen() && (r.OldStatus != r.NewStatus || r.OldClosureReason != r.NewClosureReason ||
		!sameEnd(r.OldAcceptanceEnd, r.NewAcceptanceEnd)) {
		return stays(UndoNotUndoable)
	}
	if !s.mayUndo(ctx, in, f, r, rights) {
		return stays(UndoNotAllowed)
	}
	return f, res, nil
}

// mayUndo reports whether the person holds the right for every kind of value
// the undo would write.
func (s *VulnerabilityService) mayUndo(ctx context.Context, in UndoInput, f *vulnerability.Finding, r vulnerability.AIChangeRecord, rights UndoRights) bool {
	if r.OldStatus != r.NewStatus && !rights.Status &&
		(!rights.FixApply || !vulnerability.IsFixMove(r.OldStatus, r.NewStatus) || !s.fixIsOwn(ctx, in, f)) {
		return false
	}
	if (r.TeamAdded != nil || !sameID(r.OldAssignee, r.NewAssignee)) && !rights.Assign {
		return false
	}
	if r.ChangedSeverity() && !rights.Severity {
		return false
	}
	return len(r.TagsAdded)+len(r.TagsRemoved) == 0 || rights.Write
}

// holdsChange reports whether every value the change wrote is still there.
func holdsChange(f *vulnerability.Finding, r vulnerability.AIChangeRecord) bool {
	// The team is gone, or the record names nothing any more (the team itself
	// was deleted): somebody changed the finding since.
	if r.TeamAdded != nil && !r.TeamAssigned ||
		r.TeamAdded == nil && !movesFinding(r) && sameID(r.OldAssignee, r.NewAssignee) {
		return false
	}
	if r.OldStatus != r.NewStatus && f.Status() != r.NewStatus {
		return false
	}
	if r.OldClosureReason != r.NewClosureReason && f.ClosureReason().String() != r.NewClosureReason {
		return false
	}
	if r.ChangedSeverity() && (f.Severity() != r.NewSeverity || f.HasSeverityOverride() != r.NewOverride) {
		return false
	}
	if !sameID(r.OldAssignee, r.NewAssignee) && !sameID(f.AssignedTo(), r.NewAssignee) {
		return false
	}
	// The status takes the end of an acceptance with it when it leaves
	// accepted, so the end is only checked, never put back.
	if !sameEnd(r.OldAcceptanceEnd, r.NewAcceptanceEnd) && !sameEnd(f.AcceptanceExpiresAt(), r.NewAcceptanceEnd) {
		return false
	}
	tags := f.Tags()
	for _, t := range r.TagsAdded {
		if !slices.Contains(tags, t) {
			return false
		}
	}
	for _, t := range r.TagsRemoved {
		if slices.Contains(tags, t) {
			return false
		}
	}
	return true
}

// fixIsOwn is the rule of a fix claim: the finding is the person's to fix.
func (s *VulnerabilityService) fixIsOwn(ctx context.Context, in UndoInput, f *vulnerability.Finding) bool {
	if s.fixAppliers != nil {
		return s.fixAppliers(ctx, in.TenantID, in.ActorID, []*vulnerability.Finding{f})[f.ID()]
	}
	return sameID(f.AssignedTo(), &in.ActorID)
}

// survivingFinding is the finding a merged one goes on as, when the caller may
// see it.
func (s *VulnerabilityService) survivingFinding(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) string {
	id := f.DuplicateOf()
	if id == nil {
		return ""
	}
	other, err := s.findingRepo.GetByID(ctx, tenantID, *id)
	if err != nil || s.assertMayWorkOn(ctx, tenantID, other) != nil {
		return ""
	}
	return id.String()
}

// lastChange is who changed the finding after the recorded change, and when,
// from its history.
func (s *VulnerabilityService) lastChange(ctx context.Context, tenantID, findingID shared.ID, after time.Time) (string, *time.Time) {
	if s.activityService == nil {
		return "", nil
	}
	page, err := s.activityService.ListActivities(ctx, activity.ListActivitiesInput{
		TenantID: tenantID.String(), FindingID: findingID.String(), Page: 1, PageSize: 1,
		ActivityTypes: []string{
			string(vulnerability.ActivityStatusChanged), string(vulnerability.ActivityResolved), string(vulnerability.ActivityReopened),
			string(vulnerability.ActivityAssigned), string(vulnerability.ActivityUnassigned),
			string(vulnerability.ActivitySeverityChanged),
		},
	})
	if err != nil {
		s.logger.Warn("undo: read the history", "finding_id", findingID.String(), "error", err)
		return "", nil
	}
	if len(page.Data) == 0 || !page.Data[0].CreatedAt().After(after) {
		return "", nil
	}
	at := page.Data[0].CreatedAt()
	return vulnerability.ShownPersonName(page.Data[0].ActorName()), &at
}

// undoWrite puts the values of the record back and tells what follows a
// change of them.
func (s *VulnerabilityService) undoWrite(ctx context.Context, in UndoInput, r vulnerability.AIChangeRecord, f *vulnerability.Finding) error {
	old, previous := f.Status(), assigneeString(f)
	moved := r.OldStatus != r.NewStatus
	if moved {
		if err := f.RevertStatus(r.OldStatus); err != nil {
			return err
		}
	}
	reassigned := !sameID(r.OldAssignee, r.NewAssignee)
	if reassigned {
		if err := s.restoreAssignee(ctx, in, r.OldAssignee, f); err != nil {
			return err
		}
	}
	for _, t := range r.TagsAdded {
		f.RemoveTag(t)
	}
	for _, t := range r.TagsRemoved {
		f.AddTag(t)
	}

	write := vulnerability.WithoutAIChange(ctx)
	write = vulnerability.WithAIUndo(write, vulnerability.AIUndo{TenantID: in.TenantID, ChangeID: r.ID, FindingID: f.ID(), ActorID: in.ActorID, Team: r.TeamAdded})
	write = vulnerability.WithPersonMove(write)
	if moved {
		write = s.ticketSyncCtx(write, in.TenantID, []*vulnerability.Finding{f})
	}
	if err := s.findingRepo.Update(write, f); err != nil {
		return fmt.Errorf("undo change: %w", err)
	}

	ctx = vulnerability.WithoutAIChange(ctx)
	actor := in.ActorID.String()
	if moved {
		if s.activityService != nil {
			if _, err := s.activityService.RecordLifecycleMove(ctx, activity.LifecycleMove{
				TenantID: in.TenantID.String(), FindingID: f.ID().String(), ActorID: &actor,
				OldStatus: old.String(), NewStatus: f.Status().String(), Reason: undoReason,
				Source: string(vulnerability.SourceAPI),
			}); err != nil {
				s.logger.Warn("failed to record undone status", "finding_id", f.ID().String(), "error", err)
			}
		}
		s.afterStatusChange(ctx, in.TenantID, actor, []statusChange{{f: f, old: old, new: f.Status()}})
	}
	if reassigned {
		s.auditAssignment(ctx, f, actor, previous, assigneeString(f))
		s.recordUndoneAssignment(ctx, in, f, previous)
	}
	return nil
}

// restoreAssignee gives the finding back to who held it, or to nobody when
// that person may no longer be assigned.
func (s *VulnerabilityService) restoreAssignee(ctx context.Context, in UndoInput, old *shared.ID, f *vulnerability.Finding) error {
	to, err := s.formerAssignee(ctx, in, old, f)
	switch {
	case err != nil:
		return err
	case to == nil:
		f.Unassign()
		return nil
	}
	return f.Assign(*to, in.ActorID)
}

// formerAssignee is old when that person may still be assigned, else nil.
func (s *VulnerabilityService) formerAssignee(ctx context.Context, in UndoInput, old *shared.ID, f *vulnerability.Finding) (*shared.ID, error) {
	if old == nil {
		return nil, nil
	}
	err := s.assertAssignee(ctx, in.TenantID, *old)
	if err == nil {
		err = s.assertAssigneeMayRead(ctx, f, *old)
	}
	switch {
	case err == nil:
		return old, nil
	case errors.Is(err, ErrInvalidAssignee) || errors.Is(err, ErrAssigneeCannotRead):
		return nil, nil
	}
	return nil, err
}

func (s *VulnerabilityService) recordUndoneAssignment(ctx context.Context, in UndoInput, f *vulnerability.Finding, previous string) {
	if s.activityService == nil {
		return
	}
	actor, assignee := in.ActorID.String(), assigneeString(f)
	name := func(id string) string {
		uid, err := shared.IDFromString(id)
		if err != nil || s.userRepo == nil {
			return ""
		}
		u, err := s.userRepo.GetByID(ctx, uid)
		if err != nil || u == nil {
			return ""
		}
		return vulnerability.ShownPersonName(u.Name())
	}
	var err error
	if assignee == "" {
		_, err = s.activityService.RecordUnassignment(ctx, in.TenantID.String(), f.ID().String(), &actor,
			name(previous), string(vulnerability.SourceAPI))
	} else {
		_, err = s.activityService.RecordAssignment(ctx, in.TenantID.String(), f.ID().String(), &actor, assignee, name(assignee), string(vulnerability.SourceAPI))
	}
	if err != nil {
		s.logger.Warn("failed to record undone assignment", "finding_id", f.ID().String(), "error", err)
	}
}

func sameEnd(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
