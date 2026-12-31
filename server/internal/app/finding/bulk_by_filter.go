package finding

// Bulk changes of findings selected by a filter, "select all matching" on
// the findings list (docs/architecture/findings-bulk-by-filter.md): the
// server recompiles the list's filter in the caller's scope, checks the
// count the caller confirmed, and applies the change through the same
// per-finding rules as a bulk change by ids, as an operation the caller
// reads back (GET /api/v1/operations/{id}).

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/workrights"
	"github.com/openctemio/openctem/server/internal/safego"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/operation"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// MaxBulkByFilter caps the findings one bulk change by filter touches.
	MaxBulkByFilter = 10000
	// BulkByFilterInlineMax: up to this many findings the change runs in the
	// request; above it, in the background.
	BulkByFilterInlineMax = 1000
	// BulkByFilterHourlyBudget bounds the findings a tenant changes by
	// filter per rolling hour, across every replica.
	BulkByFilterHourlyBudget = 20000
	// bulkByFilterChunk is the number of findings applied at a time; each
	// chunk reads the caller's rights and re-applies the filter first.
	bulkByFilterChunk = 100
	// bulkByFilterTimeout bounds a background run.
	bulkByFilterTimeout = 30 * time.Minute
)

// Bulk-by-filter verbs.
const (
	BulkVerbStatus   = "status"
	BulkVerbAssign   = "assign"
	BulkVerbReviewer = "reviewer"
)

var (
	// ErrBulkByFilterTooLarge: the filter selects more than MaxBulkByFilter.
	ErrBulkByFilterTooLarge = fmt.Errorf("the filter selects more than %d findings; narrow it", MaxBulkByFilter)
	// ErrBulkByFilterNotAllowed: the target is never set in bulk by filter.
	ErrBulkByFilterNotAllowed = errors.New("false positive, accepted risk and duplicate are never set in bulk by filter: request them per finding")
	// ErrBulkByFilterBudget: the tenant's hourly budget is spent.
	ErrBulkByFilterBudget = fmt.Errorf("the organization changed %d findings by filter in the last hour; try later", BulkByFilterHourlyBudget)
	// ErrBulkByFilterNoUser: only a person can run a bulk change by filter.
	ErrBulkByFilterNoUser = errors.New("a bulk change by filter needs a signed-in user")
	// ErrBulkByFilterNote: a closing change needs a note.
	ErrBulkByFilterNote = errors.New("a closing change needs a note (resolution)")
)

// SelectionChangedError: the filter, recompiled now in the caller's scope,
// selects Count findings, not the count the caller confirmed.
type SelectionChangedError struct{ Count int }

func (e *SelectionChangedError) Error() string {
	return fmt.Sprintf("the selection changed: the filter now selects %d findings", e.Count)
}

// SetOperationStore wires the operations store bulk changes by filter run
// as. Without it they are refused.
func (s *VulnerabilityService) SetOperationStore(st operation.Store) { s.operations = st }

// WorkRights reads the rights of the person work is done for, before each
// step (*workrights.Checker).
type WorkRights interface {
	Check(ctx context.Context, w workrights.Work) (context.Context, workrights.Rights, error)
}

// SetWorkRights wires the check a bulk change that outlives its request makes
// before each chunk. Without it such a change is refused.
func (s *VulnerabilityService) SetWorkRights(c WorkRights) { s.workRights = c }

// errWorkRightsUnwired: fail closed, never run on the rights of the start.
var errWorkRightsUnwired = errors.New("the check of the author's rights is not configured")

// What an operation says when it ended before its last item because of its
// author's rights. The detail of a failed read goes to the log only.
const (
	bulkStoppedInactive   = "Stopped: you no longer have access to this organization."
	bulkStoppedPermission = "Stopped: you no longer have a permission this change needs."
)

var errBulkRightsUnread = errors.New("your access could not be checked, so nothing more was changed; try again")

func bulkStoppedMessage(r *workrights.Refusal) string {
	if r.Reason == workrights.ReasonPermissionLost {
		return bulkStoppedPermission
	}
	return bulkStoppedInactive
}

type findingIDsRepo interface {
	IDsWhere(ctx context.Context, w *filterspec.Where, limit int) ([]shared.ID, error)
}

// SelectFindings gives the findings the filter shows this caller now, at most
// limit and one more, which tells that there are too many.
func (s *VulnerabilityService) SelectFindings(ctx context.Context, c FilterCaller, in *filterspec.Spec, limit int) ([]shared.ID, error) {
	repo, ok := s.findingRepo.(findingIDsRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	where, err := filterspec.Compile(vulnerability.WithFindingDefaults(in), vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}
	return repo.IDsWhere(ctx, where, limit+1)
}

// BulkByFilterInput is one bulk change by filter.
type BulkByFilterInput struct {
	Caller FilterCaller
	Verb   string
	// Spec is the list's filter, parsed strictly (paging and sort ignored).
	Spec          *filterspec.Spec
	ExpectedCount int
	// IdempotencyKey makes a retried request return the first one's
	// operation; RequestHash identifies the request it was used with.
	IdempotencyKey string
	RequestHash    string
	// Status is the status change (verb status): Status, Resolution,
	// ClosureReason and the caller's permissions. FindingIDs is ignored.
	Status BulkUpdateStatusInput
	// AssigneeID is the user to assign (verb assign).
	AssigneeID string
	// Reviewer is the change of the reviewer's place (verb reviewer); By and
	// the rights in it are replaced by those read before each chunk.
	Reviewer ReviewerChange
	Audit    audit.AuditContext
}

// BulkByFilterResult is the operation, and whether it runs in the background.
type BulkByFilterResult struct {
	Operation *operation.Operation
	Async     bool
	Replay    bool
}

// BulkByFilter selects the findings of in.Spec as the caller, checks the
// expected count, the cap and the tenant's hourly budget, records an
// operation and applies the change: inline up to BulkByFilterInlineMax, in
// the background above. Each chunk reads the caller's rights now (a lost one
// stops the change, workrights) and recompiles the filter as the caller
// restricted to the chunk's ids, so a finding that left the filter or the
// caller's scope since the count is skipped, and goes through the bulk
// service of its verb (per-finding transition rules, data scope, audit).
func (s *VulnerabilityService) BulkByFilter(ctx context.Context, in BulkByFilterInput) (*BulkByFilterResult, error) {
	if s.operations == nil {
		return nil, errors.New("operations store not configured")
	}
	if s.workRights == nil {
		return nil, errWorkRightsUnwired
	}
	repo, ok := s.findingRepo.(findingIDsRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	userID, err := shared.IDFromString(in.Caller.UserID)
	if err != nil || in.Caller.UserID == "" {
		return nil, ErrBulkByFilterNoUser
	}
	tenantID, err := shared.IDFromString(in.Caller.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	kind, err := s.checkBulkByFilterVerb(ctx, tenantID, in)
	if err != nil {
		return nil, err
	}

	actor, err := s.FilterActor(ctx, in.Caller)
	if err != nil {
		return nil, err
	}
	spec := vulnerability.WithFindingDefaults(in.Spec)
	where, err := filterspec.Compile(spec, vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}

	// A replay returns the first request's operation before anything is
	// recounted or changed.
	if in.IdempotencyKey != "" {
		prev, err := s.operations.ByKey(ctx, tenantID, userID, in.IdempotencyKey)
		switch {
		case err == nil:
			if prev.RequestHash != in.RequestHash {
				return nil, operation.ErrIdempotencyMismatch
			}
			return &BulkByFilterResult{Operation: prev, Async: prev.Status == operation.StatusRunning, Replay: true}, nil
		case !errors.Is(err, operation.ErrNotFound):
			return nil, err
		}
	}

	ids, err := repo.IDsWhere(ctx, where, MaxBulkByFilter+1)
	if err != nil {
		return nil, err
	}
	if len(ids) > MaxBulkByFilter {
		return nil, ErrBulkByFilterTooLarge
	}
	if len(ids) != in.ExpectedCount {
		return nil, &SelectionChangedError{Count: len(ids)}
	}
	// The hourly budget is checked by the insert itself, under a per-tenant
	// lock, so concurrent requests cannot overrun it together.
	op, replay, err := s.operations.Create(ctx, &operation.Operation{
		TenantID: tenantID, CreatedBy: userID, Kind: kind,
		IdempotencyKey: in.IdempotencyKey, RequestHash: in.RequestHash, Total: len(ids),
	}, operation.Budget{
		Kinds: []operation.Kind{operation.KindFindingsBulkStatus, operation.KindFindingsBulkAssign, operation.KindFindingsBulkReviewer},
		Since: time.Now().Add(-time.Hour), Max: BulkByFilterHourlyBudget,
	})
	if errors.Is(err, operation.ErrBudget) {
		return nil, ErrBulkByFilterBudget
	}
	if err != nil {
		return nil, err
	}
	if replay {
		return &BulkByFilterResult{Operation: op, Async: op.Status == operation.StatusRunning, Replay: true}, nil
	}
	s.auditBulkByFilter(ctx, in, op, spec, "started", operation.Progress{})

	run := func(ctx context.Context) {
		var p operation.Progress
		runErr := s.runBulkByFilterSafe(ctx, in, op, spec, ids, &p)
		status, msg := operation.StatusSucceeded, ""
		if lost, ok := workrights.AsRefusal(runErr); ok {
			status, msg, p.StopReason = operation.StatusStopped, bulkStoppedMessage(lost), string(lost.Reason)
		} else if runErr != nil {
			status, msg = operation.StatusFailed, runErr.Error()
		}
		// The outcome is recorded even when the run's deadline passed.
		end := context.WithoutCancel(ctx)
		if err := s.operations.Finish(end, tenantID, op.ID, status, p, msg); err != nil {
			s.logger.Error("bulk by filter: finish operation", "operation_id", op.ID.String(), "error", err)
		}
		s.auditBulkByFilter(end, in, op, spec, string(status), p)
	}
	if len(ids) <= BulkByFilterInlineMax {
		// A client that disconnects does not stop a change half way.
		inline, cancel := context.WithTimeout(context.WithoutCancel(ctx), bulkByFilterTimeout)
		run(inline)
		cancel()
		done, err := s.operations.Get(ctx, tenantID, userID, op.ID)
		if err != nil {
			return nil, err
		}
		return &BulkByFilterResult{Operation: done}, nil
	}
	// The background run keeps the request's values, not its cancellation.
	// The rights among them are replaced before each chunk.
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), bulkByFilterTimeout)
	safego.Go(s.logger, "finding:bulk-by-filter", func() {
		defer cancel()
		run(bg)
	})
	return &BulkByFilterResult{Operation: op, Async: true}, nil
}

// checkBulkByFilterVerb validates the change before anything is read.
func (s *VulnerabilityService) checkBulkByFilterVerb(ctx context.Context, tenantID shared.ID, in BulkByFilterInput) (operation.Kind, error) {
	switch in.Verb {
	case BulkVerbStatus:
		st, err := vulnerability.ParseFindingStatus(in.Status.Status)
		if err != nil {
			return "", fmt.Errorf("%w: %w", shared.ErrValidation, err)
		}
		for _, d := range vulnerability.FindingLensStatuses(vulnerability.FindingLensDispositioned) {
			if st == d {
				return "", ErrBulkByFilterNotAllowed
			}
		}
		if st.IsClosed() && strings.TrimSpace(in.Status.Resolution) == "" {
			return "", ErrBulkByFilterNote
		}
		return operation.KindFindingsBulkStatus, nil
	case BulkVerbAssign:
		assignee, err := shared.IDFromString(in.AssigneeID)
		if err != nil {
			return "", fmt.Errorf("%w: invalid user id format", shared.ErrValidation)
		}
		if err := s.assertAssignee(ctx, tenantID, assignee); err != nil {
			return "", err
		}
		return operation.KindFindingsBulkAssign, nil
	case BulkVerbReviewer:
		if err := s.assertReviewer(ctx, tenantID, in.Reviewer.To); err != nil {
			return "", err
		}
		return operation.KindFindingsBulkReviewer, nil
	}
	return "", fmt.Errorf("%w: unknown bulk verb", shared.ErrValidation)
}

// errBulkByFilterInternal is what an operation records when its run
// panicked (the panic itself goes to the log only).
var errBulkByFilterInternal = errors.New("internal error while applying the change")

// runBulkByFilterSafe runs runBulkByFilter and turns a panic into a failed
// run: a background run has no request recoverer above it, so a panic would
// otherwise stop the whole API process and leave the operation running.
func (s *VulnerabilityService) runBulkByFilterSafe(ctx context.Context, in BulkByFilterInput, op *operation.Operation,
	spec *filterspec.Spec, ids []shared.ID, p *operation.Progress,
) (err error) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("bulk by filter: run panicked", "operation_id", op.ID.String(), "panic", fmt.Sprint(r))
			err = errBulkByFilterInternal
		}
	}()
	return s.runBulkByFilter(ctx, in, op, spec, ids, p)
}

// runBulkByFilter applies the change chunk by chunk and records progress in
// p (kept up to the last finished chunk when the run stops early). ctx is
// only the base of each chunk's context: every right comes from the check.
func (s *VulnerabilityService) runBulkByFilter(ctx context.Context, in BulkByFilterInput, op *operation.Operation,
	spec *filterspec.Spec, ids []shared.ID, p *operation.Progress,
) error {
	repo, _ := s.findingRepo.(findingIDsRepo)
	work := workrights.Work{TenantID: op.TenantID, PersonID: op.CreatedBy, Permissions: bulkByFilterPermissions(in)}
	tenantID := op.TenantID.String()
	var told assignedAct
	if assignee, err := shared.IDFromString(in.AssigneeID); err == nil && in.Verb == BulkVerbAssign {
		// One notice for what was assigned, also when the run stops early.
		defer func() { s.tellAssigned(context.WithoutCancel(ctx), assignee, &op.CreatedBy, &told) }()
	}
	if in.Verb == BulkVerbReviewer {
		defer func() {
			c := in.Reviewer
			c.By = op.CreatedBy
			s.tellReviewer(context.WithoutCancel(ctx), c, &told)
		}()
	}
	for start := 0; start < len(ids); start += bulkByFilterChunk {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := ids[start:min(start+bulkByFilterChunk, len(ids))]
		actCtx, rights, err := s.workRights.Check(ctx, work)
		if errors.Is(err, workrights.ErrUnread) {
			s.logger.Error("bulk by filter: read the author's rights", "operation_id", op.ID.String(), "error", logger.SanitizeError(workrights.Cause(err)))
			return errBulkRightsUnread
		}
		if err != nil {
			return err
		}
		// Re-apply the filter to this chunk with the caller's data now.
		still, err := s.chunkStillSelected(actCtx, repo, spec, rights, chunk)
		if err != nil {
			return err
		}
		keep := make(map[shared.ID]bool, len(still))
		apply := make([]string, 0, len(still))
		for _, id := range still {
			keep[id] = true
			apply = append(apply, id.String())
		}
		for _, id := range chunk {
			if !keep[id] {
				p.Skipped++
				p.Items = appendItem(p.Items, operation.ItemResult{ID: id.String(), Outcome: BulkRowSkipped, Code: RefusalNotFound,
					Reason: "no longer matches the filter, or is outside what you can see"})
			}
		}
		if len(apply) > 0 {
			var res *BulkUpdateResult
			switch in.Verb {
			case BulkVerbStatus:
				input := in.Status
				input.FindingIDs, input.ActorID = apply, work.PersonID.String()
				input.BulkLimit = BulkLimit{CountedElsewhere: true}
				input.HasStatusPermission = rights.Has(permission.FindingsStatus)
				input.HasVerifyPermission = rights.Has(permission.FindingsVerify)
				input.HasFixApplyPermission = rights.Has(permission.FindingsFixApply)
				input.HasApprovePermission = rights.Has(permission.FindingsApprove)
				res, err = s.BulkUpdateFindingsStatus(actCtx, tenantID, input)
			case BulkVerbAssign:
				res, err = s.BulkAssignFindings(actCtx, tenantID, BulkAssignInput{
					FindingIDs: apply, UserID: in.AssigneeID, AssignerID: work.PersonID.String(), act: &told,
					BulkLimit: BulkLimit{CountedElsewhere: true},
				})
			case BulkVerbReviewer:
				c := in.Reviewer
				c.matched, c.BulkLimit = true, BulkLimit{CountedElsewhere: true}
				c.By, c.MayVerify, c.MayAssign = work.PersonID, rights.Has(permission.FindingsVerify), rights.Has(permission.FindingsAssign)
				res, err = s.bulkSetReviewer(actCtx, tenantID, apply, c, &told)
			}
			if err != nil {
				return err
			}
			p.Succeeded += res.Updated
			p.Skipped += res.Skipped
			p.Failed += res.Failed
			for _, r := range res.Rows {
				p.Items = appendItem(p.Items, operation.ItemResult{ID: r.FindingID, Outcome: r.Outcome, Reason: r.Reason, Code: r.Code, Person: r.Person})
			}
		}
		p.Processed += len(chunk)
		if err := s.operations.Advance(ctx, op.TenantID, op.ID, *p); err != nil {
			s.logger.Warn("bulk by filter: record progress", "operation_id", op.ID.String(), "error", err)
		}
	}
	return nil
}

// bulkByFilterPermissions are the permissions the change needs to go on:
// those of its route, and the one its target asks for when the author held it
// at the start (without it the change fails from the first finding, with the
// reason).
func bulkByFilterPermissions(in BulkByFilterInput) []permission.Permission {
	if in.Verb == BulkVerbAssign {
		return []permission.Permission{permission.FindingsBulkUpdate, permission.FindingsAssign}
	}
	if in.Verb == BulkVerbReviewer {
		need := []permission.Permission{permission.FindingsBulkUpdate, permission.FindingsVerify}
		if to := in.Reviewer.To; to != nil && *to != in.Reviewer.By && in.Reviewer.MayAssign {
			need = append(need, permission.FindingsAssign)
		}
		return need
	}
	need := []permission.Permission{permission.FindingsBulkUpdate, permission.FindingsStatus}
	st, _ := vulnerability.ParseFindingStatus(in.Status.Status)
	switch {
	case st == vulnerability.FindingStatusResolved && in.Status.HasVerifyPermission:
		need = append(need, permission.FindingsVerify)
	case st == vulnerability.FindingStatusFixApplied && in.Status.HasFixApplyPermission:
		need = append(need, permission.FindingsFixApply)
	}
	return need
}

func appendItem(items []operation.ItemResult, it operation.ItemResult) []operation.ItemResult {
	if len(items) >= operation.MaxResultRows {
		return items
	}
	return append(items, it)
}

// chunkStillSelected returns the ids of chunk that the filter, compiled as
// the caller with the rights read for this chunk, still selects.
func (s *VulnerabilityService) chunkStillSelected(ctx context.Context, repo findingIDsRepo, spec *filterspec.Spec,
	rights workrights.Rights, chunk []shared.ID,
) ([]shared.ID, error) {
	actor, err := s.FilterActor(ctx, FilterCaller{
		TenantID: rights.TenantID.String(), UserID: rights.PersonID.String(), IsAdmin: rights.Admin,
		Has: func(p string) bool { return rights.Has(permission.Permission(p)) },
	})
	if err != nil {
		return nil, err
	}
	vals := make([]any, len(chunk))
	for i, id := range chunk {
		vals[i] = id.String()
	}
	idLeaf := &filterspec.Node{Leaf: &filterspec.Leaf{Field: "id", Op: filterspec.OpIn, Values: vals}}
	narrowed := *spec
	if spec.Root == nil {
		narrowed.Root = idLeaf
	} else {
		narrowed.Root = &filterspec.Node{All: []*filterspec.Node{spec.Root, idLeaf}}
	}
	w, err := filterspec.Compile(&narrowed, vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}
	return repo.IDsWhere(ctx, w, len(chunk))
}

// auditBulkByFilter records a summary row when the change starts and when
// it ends: the verb, the operation, the filter's shape and a hash of the
// filter (never its values), the count and the outcome. Every finding it
// changes gets its own row from the bulk service of the verb.
func (s *VulnerabilityService) auditBulkByFilter(ctx context.Context, in BulkByFilterInput, op *operation.Operation,
	spec *filterspec.Spec, phase string, p operation.Progress,
) {
	if s.auditService == nil {
		return
	}
	shape := make([]string, 0, len(spec.Leaves()))
	for _, l := range spec.Leaves() {
		shape = append(shape, l.Field+":"+string(l.Op))
	}
	sort.Strings(shape)
	target := in.Status.Status
	if in.Verb == BulkVerbAssign {
		target = in.AssigneeID
	}
	if in.Verb == BulkVerbReviewer {
		target = "nobody"
		if in.Reviewer.To != nil {
			target = in.Reviewer.To.String()
		}
	}
	ev := audit.NewSuccessEvent(auditdom.ActionFindingBulkUpdated, auditdom.ResourceTypeFinding, op.ID.String()).
		WithMessage(fmt.Sprintf("Bulk %s by filter %s: %d findings", in.Verb, phase, op.Total)).
		WithMetadata("operation_id", op.ID.String()).
		WithMetadata("by_filter", true).
		WithMetadata("verb", in.Verb).
		WithMetadata("target", target).
		WithMetadata("phase", phase).
		WithMetadata("count", op.Total).
		WithMetadata("filter", shape).
		WithMetadata("filter_hash", in.RequestHash).
		WithMetadata("search", spec.Q != "").
		WithSeverity(auditdom.SeverityHigh)
	if phase != "started" {
		ev = ev.WithMetadata("succeeded", p.Succeeded).WithMetadata("skipped", p.Skipped).WithMetadata("failed", p.Failed).
			WithMetadata("remaining", op.Total-p.Processed)
	}
	if p.StopReason != "" {
		ev = ev.WithMetadata("stop_reason", p.StopReason)
	}
	if err := s.auditService.LogEvent(ctx, in.Audit, ev); err != nil {
		s.logger.Warn("audit bulk by filter failed", "operation_id", op.ID.String(), "error", err)
	}
}

// GetOperation reads an operation of its creator (operation.ErrNotFound for
// any other caller, any other tenant or an unknown id).
func (s *VulnerabilityService) GetOperation(ctx context.Context, tenantID, userID, id shared.ID) (*operation.Operation, error) {
	if s.operations == nil {
		return nil, operation.ErrNotFound
	}
	return s.operations.Get(ctx, tenantID, userID, id)
}
