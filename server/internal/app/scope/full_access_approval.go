package scope

// A target added or put into effect by a member whose data scope is limited
// waits for somebody with access to all assets, also where the organization
// asks for no approvals, unless it is one exact name or address of which they
// see every matching asset. Otherwise a target could let scans reach assets
// its author may not see. The approver needs access to everything the target
// reaches (changeableTarget); owners and administrators always have it.
// Rules: server/docs/rfcs/RFC-054-scope-model.md, "Data scope".

import (
	"context"
	"fmt"
	"strings"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// personScopes answers the data scope of a person who is not the caller
// (*datascope.Enforcer).
type personScopes interface {
	ForUser(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error)
}

// approvalsFor is the number of approvals an entry of reach r needs when
// actor puts it into effect: the organization's policy count, and at least
// one when actor does not see everything the entry reaches (waits).
func (s *Service) approvalsFor(ctx context.Context, tenantID shared.ID, actor Actor, r entryReach, policy int) (approvals int, waits bool, err error) {
	if actor.system() {
		return policy, false, nil
	}
	// Having created the entry gives no access to what it reaches.
	r.createdBy, r.pending = "", false
	access, err := s.changeAccess(ctx, tenantID, []entryReach{r})
	if err != nil {
		return 0, false, err
	}
	if access[0] != ChangeAll {
		return max(policy, 1), true, nil
	}
	return policy, false, nil
}

// withFullAccessApproval completes the decision for a new entry with its
// approvals. An exact name does not discover for an author whose data scope
// is limited, unless they ask for it: discovery reaches names that appear
// later, so with it the entry would always wait.
func (s *Service) withFullAccessApproval(ctx context.Context, tenantID shared.ID, t scopedom.TargetType, in CreateTargetInput, d entryDecision, policy int) (entryDecision, error) {
	r := entryReach{
		kind: scopedom.ExclusionType(t), pattern: in.Pattern,
		discovers: (in.Discovery == nil || *in.Discovery) && d.expiresAt == nil &&
			(t == scopedom.TargetTypeDomain || t == scopedom.TargetTypeSubdomain),
	}
	var err error
	d.approvals, d.fullAccess, err = s.approvalsFor(ctx, tenantID, in.Actor, r, policy)
	if err != nil || !d.fullAccess || in.Discovery != nil || !r.discovers || !isExactClosingRule(r.kind, r.pattern) {
		return d, err
	}
	off := false
	d.discovery, r.discovers = &off, false
	d.approvals, d.fullAccess, err = s.approvalsFor(ctx, tenantID, in.Actor, r, policy)
	return d, err
}

// SeesAllAssets reports whether the caller has access to all assets of the
// organization. Without a data scope resolver it is an error.
func (s *Service) SeesAllAssets(ctx context.Context, tenantID string) (bool, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if s.dataScope == nil {
		return false, fmt.Errorf("scope access: the data scope is not configured")
	}
	ds, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return false, fmt.Errorf("resolve data scope: %w", err)
	}
	return !ds.Restricted(), nil
}

// FullAccessAmong returns the first limit of the people who have access to all
// assets of the organization; none without a way to read other people's data
// scope.
func (s *Service) FullAccessAmong(ctx context.Context, tenantID shared.ID, people []scopedom.Approver, limit int) ([]scopedom.Approver, error) {
	scopes, ok := s.dataScope.(personScopes)
	if !ok {
		return nil, nil
	}
	var out []scopedom.Approver
	for _, p := range people {
		if len(out) == limit {
			break
		}
		uid, err := shared.IDFromString(p.UserID)
		if err != nil {
			continue
		}
		ds, err := personScope(ctx, scopes, tenantID, uid)
		if err != nil {
			return nil, fmt.Errorf("resolve a member's data scope: %w", err)
		}
		if !ds.Restricted() {
			out = append(out, p)
		}
	}
	return out, nil
}

// FindsNoFurtherNames reports whether an entry names one hostname and could
// discover names under it, but its discovery is off.
func FindsNoFurtherNames(t *scopedom.Target) bool {
	return !t.DiscoverySetting() && t.ExpiresAt() == nil && (t.IsActive() || t.IsPending()) &&
		(t.TargetType() == scopedom.TargetTypeDomain || t.TargetType() == scopedom.TargetTypeSubdomain) &&
		isExactClosingRule(scopedom.ExclusionType(t.TargetType()), t.Pattern())
}

// requesterAccess is what the person who requested a waiting entry sees of it.
type requesterAccess struct {
	// waits: they do not see everything it reaches, are no longer an active
	// member, or that cannot be read.
	waits bool
	// person: a person requested it, not the platform.
	person bool
	// hiddenAddress: they see everything but an asset on an address of its name.
	hiddenAddress bool
}

// requesterScopes keeps the data scope of each requester for one call, so a
// person is resolved once however many entries they requested.
type requesterScopes map[string]*requesterScope

type requesterScope struct {
	ds  *shared.DataScope
	err error
}

// of resolves the data scope the person holds now. A person who left the
// organization or whose membership is disabled is an error.
func (m requesterScopes) of(ctx context.Context, s *Service, tenantID shared.ID, createdBy string) (*shared.DataScope, error) {
	if r, ok := m[createdBy]; ok {
		return r.ds, r.err
	}
	r := &requesterScope{}
	m[createdBy] = r
	uid, err := shared.IDFromString(createdBy)
	if err != nil {
		r.err = fmt.Errorf("scope entry approval: the requester is unknown")
		return nil, r.err
	}
	people, ok := s.dataScope.(personScopes)
	if !ok {
		r.err = fmt.Errorf("scope entry approval: the data scope of the requester cannot be read")
		return nil, r.err
	}
	if r.ds, err = personScope(ctx, people, tenantID, uid); err != nil {
		r.ds, r.err = nil, fmt.Errorf("resolve the requester's data scope: %w", err)
	}
	return r.ds, r.err
}

// requestersAccess answers for each entry what its requester sees of it, in
// order. Each requester is resolved once and all their entries are matched
// together, so the reads grow with the people, not with the entries.
func (s *Service) requestersAccess(ctx context.Context, tenantID shared.ID, scopes requesterScopes, entries []entryReach) []requesterAccess {
	out := make([]requesterAccess, len(entries))
	byPerson := map[string][]int{}
	people := make([]string, 0, 1)
	for i, e := range entries {
		if e.createdBy == "" || strings.HasPrefix(e.createdBy, "system:") {
			continue // the platform, not a person
		}
		out[i] = requesterAccess{waits: true, person: true}
		if _, ok := byPerson[e.createdBy]; !ok {
			people = append(people, e.createdBy)
		}
		byPerson[e.createdBy] = append(byPerson[e.createdBy], i)
	}
	for _, person := range people {
		at := byPerson[person]
		access, onlyAddress, err := s.requesterAccess(ctx, tenantID, scopes, person, entries, at)
		if err != nil {
			s.logger.Warn("scope entry approval: requester", "tenant_id", tenantID.String(), "entries", len(at),
				"error", logger.SanitizeError(err))
			continue
		}
		for k, i := range at {
			out[i].waits, out[i].hiddenAddress = access[k] != ChangeAll, onlyAddress[k]
		}
	}
	return out
}

// requesterAccess is the access of one person to the entries at the given
// positions. Having requested an entry gives no access to what it reaches.
func (s *Service) requesterAccess(ctx context.Context, tenantID shared.ID, scopes requesterScopes, person string, entries []entryReach, at []int) (access []ChangeAccess, onlyAddress map[int]bool, err error) {
	ds, err := scopes.of(ctx, s, tenantID, person)
	if err != nil {
		return nil, nil, err
	}
	theirs := make([]entryReach, len(at))
	for k, i := range at {
		theirs[k] = entries[i]
		theirs[k].createdBy, theirs[k].pending = "", false
	}
	check := s.newReachCheck(tenantID, theirs)
	access, err = check.within(ctx, ds)
	return access, check.onlyAddress, err
}

// approversNeedFullAccess reports for each pending target whether only
// somebody with access to all assets can approve it: it reaches assets that
// appear later, or its requester does not see everything it reaches.
func (s *Service) approversNeedFullAccess(ctx context.Context, tenantID shared.ID, targets []*scopedom.Target) []bool {
	out := make([]bool, len(targets))
	exact, at := make([]entryReach, 0, len(targets)), make([]int, 0, len(targets))
	for i, t := range targets {
		r := targetReach(t)
		if r.fullOnly || r.discovers || !isExactClosingRule(r.kind, r.pattern) {
			out[i] = true
			continue
		}
		exact, at = append(exact, r), append(at, i)
	}
	for k, a := range s.requestersAccess(ctx, tenantID, requesterScopes{}, exact) {
		out[at[k]] = a.waits
	}
	return out
}

// callerMissesSome reports for each entry whether the caller cannot be shown to
// see everything it reaches. What such a caller is told about its approvers must
// be the same whether or not a hidden asset is behind it, so only people with
// access to all assets are named to them. Who may really approve is decided
// again when an approval is given.
func (s *Service) callerMissesSome(ctx context.Context, tenantID shared.ID, reach []entryReach) []bool {
	out := make([]bool, len(reach))
	if len(reach) == 0 {
		return out
	}
	asked := make([]entryReach, len(reach))
	for i, r := range reach {
		// Having requested an entry gives no access to what it reaches.
		r.createdBy, r.pending = "", false
		asked[i] = r
	}
	access, err := s.changeAccess(ctx, tenantID, asked)
	if err != nil {
		s.logger.Warn("scope entry approval: caller", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
	for i := range out {
		out[i] = err != nil || access[i] != ChangeAll
	}
	return out
}

// approversByReach answers for each target who of all may approve it: the
// people who see everything it reaches, and for a program entry the owners
// among them, because others may not know a private program. A target that
// needs full access (full, approversNeedFullAccess) names only people with
// access to all assets: another number would tell its requester that somebody
// else sees an asset behind it. Without a way to read other people's data
// scope it names all of them; an approval is checked again when given.
func (s *Service) approversByReach(ctx context.Context, tenantID shared.ID, targets []*scopedom.Target, full []bool, all []scopedom.Approver) ([][]scopedom.Approver, error) {
	reach := make([]entryReach, len(targets))
	ownersOnly := make([]bool, len(targets))
	for i, t := range targets {
		reach[i], ownersOnly[i] = targetReach(t), t.IsProgramEntry()
	}
	return s.approversOf(ctx, tenantID, reach, full, ownersOnly, all)
}

func (s *Service) approversOf(ctx context.Context, tenantID shared.ID, reach []entryReach, full, ownersOnly []bool, all []scopedom.Approver) ([][]scopedom.Approver, error) {
	out := make([][]scopedom.Approver, len(reach))
	people, ok := s.dataScope.(personScopes)
	if !ok {
		for i := range out {
			out[i] = all
		}
		return out, nil
	}
	// Having requested an entry gives no access to what it reaches, and one
	// that needs full access is not looked up for anybody.
	asked := make([]entryReach, len(reach))
	for i, r := range reach {
		r.createdBy, r.pending, r.fullOnly = "", false, r.fullOnly || full[i]
		asked[i] = r
	}
	check := s.newReachCheck(tenantID, asked)
	for _, a := range all {
		uid, err := shared.IDFromString(a.UserID)
		if err != nil {
			continue
		}
		ds, err := personScope(ctx, people, tenantID, uid)
		if err != nil {
			return nil, fmt.Errorf("resolve an approver's data scope: %w", err)
		}
		access, err := check.within(ctx, ds)
		if err != nil {
			return nil, err
		}
		for i := range reach {
			if access[i] == ChangeAll && (a.Owner || !ownersOnly[i]) {
				out[i] = append(out[i], a)
			}
		}
	}
	return out, nil
}
