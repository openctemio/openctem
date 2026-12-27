package scope

// Leftover pending scope rows (RFC-073 §6): approvals of scope entries and
// exclusions apply only in the Strict scan approval mode. Rows still
// pending in an organization that no longer requires approvals (created
// before RFC-073, or before the organization left Strict) are put into
// effect by this job, one row at a time, through the job signer's ledger
// hook (commitEntry / commitExclusion: the signer accepts the widening
// before it is saved) and audited as a system decision. A row a person
// requested takes effect only while that person is an active member who sees
// everything it reaches; otherwise it waits for somebody with access to all
// assets (full_access_approval.go). An exclusion that would close critical
// findings waits for a person to confirm it (left_strict.go). Organizations in
// Strict keep their pending rows; an unreadable mode counts as Strict.

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// pendingStore lists the tenants with pending scope rows
// (*postgres.ScopeTargetRepository).
type pendingStore interface {
	TenantsWithPending(ctx context.Context) ([]shared.ID, error)
}

// settleBatch bounds the rows of each kind one run settles per tenant; the
// next run takes the rest.
const settleBatch = 100

// ActivateLeftoverPending puts into effect the pending scope entries and
// exclusions of every organization whose scan approval mode no longer
// requires approvals for them. Idempotent; one tenant's failure is logged
// and does not stop the others. It returns the rows put into effect.
func (s *Service) ActivateLeftoverPending(ctx context.Context) (int, error) {
	store, ok := s.targetRepo.(pendingStore)
	if !ok {
		return 0, nil
	}
	tenants, err := store.TenantsWithPending(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, tid := range tenants {
		if s.entriesNeedApproval(ctx, tid) {
			continue // Strict (or unreadable): the rows wait for approvers
		}
		n, err := s.settleTenantPending(ctx, tid)
		total += n
		if err != nil {
			s.logger.Warn("scope pending settle: tenant", "tenant_id", tid.String(), "error", logger.SanitizeError(err))
		}
		if n > 0 {
			s.NotifyAdminsMsg(ctx, tid, "Scope changes waiting for approval are now in effect",
				notifymsg.Counted(n, "scope change", "scope changes")+" that waited for approval took effect: your organization requires no approvals for scope changes, and whoever requested them has access to everything they reach.",
				notificationdom.Msg("scope.pending_settled", "count", n))
			s.scheduleJoin(tid)
		}
	}
	return total, nil
}

func (s *Service) settleTenantPending(ctx context.Context, tid shared.ID) (int, error) {
	scopes := requesterScopes{}
	targets, err := s.leftoverTargets(ctx, tid, scopes)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, l := range targets {
		now := time.Now().UTC()
		before := ledgerEntryOf(l.row, now)
		l.row.Widen("", 0, now)
		if err := s.commitEntryUpdate(ctx, before, l.row); err != nil {
			return done, fmt.Errorf("put pending scope entry %s into effect: %w", l.row.ID(), err)
		}
		done++
		s.auditSettled(ctx, tid, auditdom.ActionScopeTargetActivated, auditdom.ResourceTypeScopeTarget, l.row.ID().String(), l.row.Pattern(), l.person)
	}
	exclusions, held, err := s.leftoverExclusions(ctx, tid, scopes, settleCriticalCount)
	if err != nil {
		return done, err
	}
	if len(held) > 0 {
		s.logger.Info("scope pending settle: exclusions wait for a person to confirm them", "tenant_id", tid.String(), "count", len(held))
	}
	for _, l := range exclusions {
		e := l.row
		before := ledgerExclusionOf(e, time.Now())
		if err := e.TakeEffect(""); err != nil {
			continue
		}
		if err := s.commitExclusion(ctx, before, e, false, "", func() error {
			return s.exclusionRepo.Update(ctx, e)
		}); err != nil {
			return done, fmt.Errorf("put pending scope exclusion %s into effect: %w", e.ID(), err)
		}
		done++
		s.auditSettled(ctx, tid, auditdom.ActionScopeExclusionActivated, auditdom.ResourceTypeScopeExclusion, e.ID().String(), e.Pattern(), l.person)
	}
	return done, nil
}

// settlePages bounds how many pages of pending rows of each kind one run
// looks through.
const settlePages = 20

// leftover is a pending row a run puts into effect. person: somebody
// requested it who sees everything it reaches.
type leftover[T any] struct {
	row    T
	person bool
}

// leftoverRows collects the pending rows one run puts into effect. A row that
// waits for somebody with access to all assets is not among them, and does
// not keep the run from reaching those behind it. page answers one page of
// candidates and whether it was the last.
func leftoverRows[T any](page func(n int) (rows []T, access []requesterAccess, last bool, err error)) ([]leftover[T], error) {
	var out []leftover[T]
	for n := 1; n <= settlePages; n++ {
		rows, access, last, err := page(n)
		if err != nil {
			return nil, err
		}
		for i, row := range rows {
			if access[i].waits {
				continue
			}
			if out = append(out, leftover[T]{row: row, person: access[i].person}); len(out) == settleBatch {
				return out, nil
			}
		}
		if last {
			break
		}
	}
	return out, nil
}

func (s *Service) leftoverTargets(ctx context.Context, tid shared.ID, scopes requesterScopes) ([]leftover[*scopedom.Target], error) {
	tenant := tid.String()
	return leftoverRows(func(n int) ([]*scopedom.Target, []requesterAccess, bool, error) {
		res, err := s.targetRepo.List(ctx, scopedom.TargetFilter{TenantID: &tenant, Statuses: []scopedom.Status{scopedom.StatusPending}},
			pagination.New(n, settleBatch))
		if err != nil {
			return nil, nil, false, fmt.Errorf("list pending scope entries: %w", err)
		}
		rows, reach := make([]*scopedom.Target, 0, len(res.Data)), make([]entryReach, 0, len(res.Data))
		for _, t := range res.Data {
			if t.TenantID() == tid && t.IsPending() && !t.IsProgramEntry() && !t.ExpiredAt(time.Now().UTC()) {
				rows, reach = append(rows, t), append(reach, targetReach(t))
			}
		}
		return rows, s.requestersAccess(ctx, tid, scopes, reach), len(res.Data) < settleBatch, nil
	})
}

// leftoverExclusions also answers the exclusions held back because they would
// close critical findings, or because that could not be counted within limit.
func (s *Service) leftoverExclusions(ctx context.Context, tid shared.ID, scopes requesterScopes, limit countLimit) (out []leftover[*scopedom.Exclusion], held []*scopedom.Exclusion, err error) {
	tenant := tid.String()
	counting, cancel := context.WithTimeout(ctx, limit.total)
	defer cancel()
	out, err = leftoverRows(func(n int) ([]*scopedom.Exclusion, []requesterAccess, bool, error) {
		res, err := s.exclusionRepo.List(ctx, scopedom.ExclusionFilter{TenantID: &tenant, Statuses: []scopedom.Status{scopedom.StatusPending}},
			pagination.New(n, settleBatch))
		if err != nil {
			return nil, nil, false, fmt.Errorf("list pending scope exclusions: %w", err)
		}
		rows := make([]*scopedom.Exclusion, 0, len(res.Data))
		for _, e := range res.Data {
			if e.TenantID() == tid && e.IsPending() && !e.IsApproved() && e.RejectedBy() == "" {
				rows = append(rows, e)
			}
		}
		access := s.closingRequesters(ctx, tid, scopes, rows)
		for _, i := range s.closesCritical(counting, tid, rows, access, limit.each) {
			access[i].waits = true
			held = append(held, rows[i])
		}
		return rows, access, len(res.Data) < settleBatch, nil
	})
	return out, held, err
}

// auditSettled records a leftover pending row put into effect by the system.
func (s *Service) auditSettled(ctx context.Context, tid shared.ID, action auditdom.Action, rt auditdom.ResourceType, id, pattern string, person bool) {
	if s.auditor == nil {
		return
	}
	message, reason := "Pending scope change put into effect: the organization no longer requires approvals for scope changes", "approvals_not_required"
	if person {
		message, reason = "Pending scope change put into effect: the organization requires no approvals for scope changes, "+
			"and the person who requested it has access to everything it reaches", "requester_sees_everything"
	}
	ev := auditapp.NewSuccessEvent(action, rt, id).WithResourceName(pattern).
		WithMessage(message).
		WithSeverity(auditdom.SeverityMedium).WithMetadata("actor", "system").WithMetadata("reason", reason)
	if err := s.auditor.LogEvent(ctx, auditapp.AuditContext{TenantID: tid.String()}, ev); err != nil {
		s.logger.Warn("scope pending settle: audit", "error", logger.SanitizeError(err))
	}
}
