// Package remediation implements the application service for remediation groups
// (RFC-015): grouping findings by the fix that resolves them and resolving a
// whole group in one action.
package remediation

import (
	"context"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// BulkResolver is the slice of the finding service the group resolve needs.
type BulkResolver interface {
	BulkUpdateFindingsStatus(ctx context.Context, tenantID string, input finding.BulkUpdateStatusInput) (*finding.BulkUpdateResult, error)
}

// Guard is the abuse-guard slice (size ceiling + hourly budget) applied before a
// bulk resolve.
type Guard interface {
	CheckBulk(ctx context.Context, tenantID shared.ID, size int, operatorApproved bool) error
}

// GroupService lists remediation groups and resolves a whole group at once.
type GroupService struct {
	keys     remediationdom.KeyRepository
	resolver BulkResolver
	guard    Guard
	logger   *logger.Logger

	dataScope *datascope.Enforcer // Layer 2 scope; nil = unrestricted
}

// SetDataScope wires the Layer 2 data-scope enforcer.
func (s *GroupService) SetDataScope(e *datascope.Enforcer) { s.dataScope = e }

// NewGroupService constructs the service. guard may be nil (no abuse gate).
func NewGroupService(keys remediationdom.KeyRepository, resolver BulkResolver, guard Guard, log *logger.Logger) *GroupService {
	return &GroupService{keys: keys, resolver: resolver, guard: guard, logger: log.With("service", "remediation_group")}
}

// ListGroups returns the tenant's remediation groups over the open findings
// the request's caller may see (Layer 2 data scope; pentest findings are never
// grouped).
func (s *GroupService) ListGroups(ctx context.Context, tenantID shared.ID) ([]remediationdom.Group, error) {
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.keys.ListGroups(ctx, tenantID, closedStatusStrings(), scope)
}

// ResolveGroupInput parameterizes a group resolve.
type ResolveGroupInput struct {
	Key        string
	Status     string // fix_applied (the default and the only target)
	Resolution string // the note of the fix claim (required)
	ActorID    string
	// HasVerifyPermission is kept for the bulk path's resolve gate; a group
	// resolve never closes findings.
	HasVerifyPermission bool
	// HasFixApplyPermission: a fix claim needs findings:fix_apply.
	HasFixApplyPermission bool
	// OperatorApproved lets an over-ceiling bulk through the abuse guard.
	OperatorApproved bool
}

// ErrGroupResolveClosesNothing refuses a group or campaign resolve that asks
// to close findings: a group shares a fix, not the proof that each finding
// is gone. Each member is verified on its own (covered scan, retest, or a
// reviewer on the finding).
var ErrGroupResolveClosesNothing = fmt.Errorf("%w: a group resolve marks its findings fixed (fix_applied); each finding is then verified on its own (covered scan, retest or a reviewer), never closed for the group", shared.ErrValidation)

// ResolveGroup marks every open, in-scope, non-pentest finding of a group
// fixed: the "mark fixed" of the finding bulk path (legal steps to
// fix_applied, findings:fix_apply, a note, the person's own findings only,
// a proof-of-fix re-check queued per finding), behind the bulk abuse guard.
// The result names every finding that was not updated and why.
func (s *GroupService) ResolveGroup(ctx context.Context, tenantID shared.ID, in ResolveGroupInput) (*finding.BulkUpdateResult, error) {
	status := in.Status
	if status == "" {
		status = string(vulnerability.FindingStatusFixApplied)
	}
	if status != string(vulnerability.FindingStatusFixApplied) {
		return nil, ErrGroupResolveClosesNothing
	}
	// Refuse before counting the group (and spending the bulk budget); the
	// bulk path checks the same rules again.
	if !in.HasFixApplyPermission {
		return nil, finding.ErrFixApplyRequiresPermission
	}
	if strings.TrimSpace(in.Resolution) == "" {
		return nil, finding.ErrNoteRequired
	}

	// Only the caller's in-scope findings are counted against the abuse guard
	// and sent to the bulk path (which checks the scope again), so a group's
	// out-of-scope members are neither changed nor reported.
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	excl := closedStatusStrings()
	ids, err := s.keys.OpenFindingIDs(ctx, tenantID, in.Key, excl, scope)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return &finding.BulkUpdateResult{}, nil
	}

	if s.guard != nil {
		if err := s.guard.CheckBulk(ctx, tenantID, len(ids), in.OperatorApproved); err != nil {
			return nil, err
		}
	}

	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}

	s.logger.Info("resolving remediation group", "tenant", tenantID.String(), "key", sanitizeLogValue(in.Key), "count", len(idStrs), "status", logger.SanitizeValue(status))
	return s.resolver.BulkUpdateFindingsStatus(ctx, tenantID.String(), finding.BulkUpdateStatusInput{
		FindingIDs:            idStrs,
		Status:                status,
		Resolution:            in.Resolution,
		ActorID:               in.ActorID,
		HasVerifyPermission:   in.HasVerifyPermission,
		HasFixApplyPermission: in.HasFixApplyPermission,
		WalkToFixApplied:      true,
		BulkLimit:             finding.BulkLimit{CountedElsewhere: true},
	})
}

// sanitizeLogValue strips CR/LF and other control characters from an
// attacker-influenceable value before it is logged, preventing log-forging when
// the logger runs in text mode. The remediation key comes from the request URL,
// so it is user-controlled. Also length-capped to bound log size.
func sanitizeLogValue(s string) string {
	const maxLen = 128
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	// The explicit ReplaceAll pair is the form CodeQL go/log-injection accepts
	// as a barrier; strings.Map below then drops the remaining control chars.
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r < 0x20 {
			return -1
		}
		return r
	}, s)
}

// closedStatusStrings returns the closed finding statuses as strings, to exclude
// already-closed findings from groups and resolves.
func closedStatusStrings() []string {
	cs := vulnerability.ClosedFindingStatuses()
	out := make([]string, 0, len(cs))
	for _, s := range cs {
		out = append(out, string(s))
	}
	return out
}

// OpenGroupFindings returns the open findings of a group the caller may see.
func (s *GroupService) OpenGroupFindings(ctx context.Context, tenantID shared.ID, key string) ([]shared.ID, error) {
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.keys.OpenFindingIDs(ctx, tenantID, key, closedStatusStrings(), scope)
}

// ListGroupsWork is ListGroups with how far the work on each group is.
// freeOnly counts only findings that are in no task.
func (s *GroupService) ListGroupsWork(ctx context.Context, tenantID shared.ID, freeOnly bool) ([]remediationdom.GroupWork, error) {
	reader, ok := s.keys.(remediationdom.GroupWorkReader)
	if !ok {
		return nil, fmt.Errorf("remediation groups: the work on them cannot be read")
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return reader.ListGroupsWork(ctx, tenantID, closedStatusStrings(), scope, freeOnly)
}

// GroupOwners says whose assets the findings of the groups named by keys are
// on, within what the caller may see.
func (s *GroupService) GroupOwners(ctx context.Context, tenantID shared.ID, keys []string, freeOnly bool) (map[string][]remediationdom.GroupOwner, error) {
	reader, ok := s.keys.(remediationdom.GroupWorkReader)
	if !ok {
		return nil, fmt.Errorf("remediation groups: the work on them cannot be read")
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return reader.GroupOwners(ctx, tenantID, keys, closedStatusStrings(), scope, freeOnly)
}

// TicketKeys returns, for the findings that have an active tracker issue of
// their own, its key. The caller has checked that the findings are theirs to
// see.
func (s *GroupService) TicketKeys(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]string, error) {
	reader, ok := s.keys.(remediationdom.GroupWorkReader)
	if !ok {
		return nil, fmt.Errorf("remediation groups: the issues of findings cannot be read")
	}
	if len(findingIDs) == 0 {
		return map[shared.ID]string{}, nil
	}
	return reader.TicketKeys(ctx, tenantID, findingIDs)
}

// OwnerName is the name of a member or a team of the organization.
func (s *GroupService) OwnerName(ctx context.Context, tenantID, id shared.ID, team bool) (string, error) {
	reader, ok := s.keys.(remediationdom.GroupWorkReader)
	if !ok {
		return "", fmt.Errorf("remediation groups: owners cannot be read")
	}
	return reader.OwnerName(ctx, tenantID, id, team)
}
