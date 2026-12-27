package scope

// Who may change an existing scope entry. An entry decides what scans may
// probe, so a member whose data scope is limited changes only an entry whose
// whole reach they can see: one exact hostname or IP address that matches at
// least one asset, all of them in their data scope. A pattern, a network or an
// entry that discovers names also reaches assets that appear later, so it
// needs full access. An exclusion also reaches the assets that had its name
// before, were merged with one that had it, or record it as their host name,
// and those on the addresses of the name (reach_addresses.go). An exact entry
// that matches nothing yet is answered like one that matches an asset they
// cannot see, also for whoever created it. One exception: they may correct or
// withdraw a target they requested, and withdraw an exclusion they requested,
// while it waits for approval: it has no effect yet.
// Rules: server/docs/architecture/authorization-matrix.md, "Data scope".

import (
	"context"
	"fmt"
	"slices"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrEntryNeedsFullAccess: the entry reaches, or would reach, assets the
// caller cannot see. The text names neither the assets nor their number.
var ErrEntryNeedsFullAccess = shared.NewDomainError("SCOPE_ENTRY_NEEDS_FULL_ACCESS",
	"Changing this entry needs access to all assets", shared.ErrForbidden)

// ErrRequestIsDeleted: whoever requested an entry takes the request back by
// deleting it, not by deactivating it.
var ErrRequestIsDeleted = shared.NewDomainError("SCOPE_REQUEST_DELETE_INSTEAD",
	"This entry waits for approval. Delete it to take your request back", shared.ErrConflict)

// ErrSettingsNeedFullAccess: the caller's data scope is limited and the scope
// settings hold for the whole organization.
var ErrSettingsNeedFullAccess = shared.NewDomainError("SCOPE_SETTINGS_NEED_FULL_ACCESS",
	"Changing the scope settings needs access to all assets", shared.ErrForbidden)

// ChangeAccess is what the caller may do to one existing entry, their
// permissions aside.
type ChangeAccess string

const (
	// ChangeAll: they see everything it reaches.
	ChangeAll ChangeAccess = "all"
	// ChangeOwnPending: an entry they requested that waits for approval. They
	// may withdraw it, and correct a target, not put it into effect.
	ChangeOwnPending ChangeAccess = "own_pending"
	// ChangeNone: it needs access to all assets.
	ChangeNone ChangeAccess = "none"
)

// entryReach is what decides the access to one entry.
type entryReach struct {
	kind      scopedom.ExclusionType
	pattern   string
	discovers bool
	createdBy string
	pending   bool // it waits for approval and was never in effect
	// exclusion: it also leaves out assets that have the name besides their
	// present one (other_names.go). A target never covers those.
	exclusion bool
	// fullOnly: a program entry that waits because it overlaps the
	// organization's own scope; seeing what it matches is not enough.
	fullOnly bool
}

func targetReach(t *scopedom.Target) entryReach {
	return entryReach{kind: scopedom.ExclusionType(t.TargetType()), pattern: t.Pattern(), discovers: t.Discovery(),
		createdBy: t.CreatedBy(), pending: t.IsPending(),
		fullOnly: t.IsProgramEntry() && t.IsPending()}
}

func exclusionReach(e *scopedom.Exclusion) entryReach {
	return entryReach{kind: e.ExclusionType(), pattern: e.Pattern(), createdBy: e.CreatedBy(), exclusion: true,
		pending: e.IsPending() && !e.IsApproved()}
}

// changeAccess answers the caller's access to each entry, in order. An error
// means it could not be decided: the caller of this refuses.
func (s *Service) changeAccess(ctx context.Context, tenantID shared.ID, entries []entryReach) ([]ChangeAccess, error) {
	if s.dataScope == nil {
		return nil, fmt.Errorf("scope entry change: the data scope is not configured")
	}
	ds, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.accessWithin(ctx, tenantID, ds, entries)
}

// accessWithin is changeAccess for the person whose data scope is ds.
func (s *Service) accessWithin(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, entries []entryReach) ([]ChangeAccess, error) {
	return s.newReachCheck(tenantID, entries).within(ctx, ds)
}

// reachCheck answers the access to the same entries for one person or for
// several. What the exact ones match in the whole organization is read once.
type reachCheck struct {
	s        *Service
	tenantID shared.ID
	entries  []entryReach
	// exact are the rules that need a look at the assets, at their positions
	// in entries.
	exact []BulkExclusionItem
	at    []int
	all   []ExclusionMatch
	// otherNames: one of them is an exclusion.
	otherNames bool
	// addresses are what the exclusions among them leave out besides.
	addresses *reachAddresses
	// onlyAddress, after within: they see everything the entry reaches but an
	// asset on an address of its name. By position of the entry.
	onlyAddress map[int]bool
}

func (s *Service) newReachCheck(tenantID shared.ID, entries []entryReach) *reachCheck {
	c := &reachCheck{s: s, tenantID: tenantID, entries: entries}
	for i, e := range entries {
		if !e.fullOnly && !e.discovers && isExactClosingRule(e.kind, e.pattern) {
			c.exact, c.at = append(c.exact, BulkExclusionItem{ExclusionType: string(e.kind), Pattern: e.pattern}), append(c.at, i)
			c.otherNames = c.otherNames || e.exclusion
		}
	}
	return c
}

func (c *reachCheck) within(ctx context.Context, ds *shared.DataScope) ([]ChangeAccess, error) {
	c.onlyAddress = map[int]bool{}
	out := make([]ChangeAccess, len(c.entries))
	if !ds.Restricted() {
		for i := range out {
			out[i] = ChangeAll
		}
		return out, nil
	}
	for i, e := range c.entries {
		out[i] = ChangeNone
		if e.pending && !ds.UserID.IsZero() && e.createdBy == ds.UserID.String() {
			out[i] = ChangeOwnPending
		}
	}
	if len(c.exact) == 0 {
		return out, nil
	}
	visible, err := c.s.matchCounts(ctx, c.tenantID, ds, c.exact, MatchParts{OtherNames: c.otherNames, ResolvingNames: true})
	if err != nil {
		return nil, err
	}
	// Read after the person's own view: an asset added in between counts as
	// one they do not see.
	if c.all == nil {
		if c.all, err = c.s.matchCounts(ctx, c.tenantID, nil, c.exact, MatchParts{OtherNames: c.otherNames, ResolvingNames: true}); err != nil {
			return nil, err
		}
	}
	onAddress, err := c.hiddenOnAddresses(ctx, ds)
	if err != nil {
		return nil, err
	}
	for j, i := range c.at {
		sees := visible[j].Matched > 0 || visible[j].Names > 0
		hidden := c.all[j].Matched > visible[j].Matched || c.all[j].Names > visible[j].Names ||
			c.entries[i].exclusion && c.all[j].OtherNames > visible[j].OtherNames
		if !sees || hidden {
			continue
		}
		if c.onlyAddress[i] = onAddress[i]; !onAddress[i] {
			out[i] = ChangeAll
		}
	}
	return out, nil
}

// MatchParts says which assets a count includes besides those a rule matches by
// their own name.
type MatchParts struct {
	// OtherNames: those that have the name besides their present one.
	OtherNames bool
	// ResolvingNames: for an address, the names that resolve to it.
	ResolvingNames bool
	// SiteTargets: for a URL of a whole site, the other assets of its host.
	SiteTargets bool
}

// matchCounter counts what rules match without their findings
// (*postgres.ScopeCoverageRepository).
type matchCounter interface {
	ExclusionMatchCounts(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []BulkExclusionItem, parts MatchParts) ([]ExclusionMatch, error)
}

// matchCounts counts the assets of the tenant each rule matches, by an asset's
// own name and by parts, within ds (nil: all of them).
func (s *Service) matchCounts(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []BulkExclusionItem, parts MatchParts) ([]ExclusionMatch, error) {
	if s.exclusionMatches == nil {
		return nil, fmt.Errorf("scope entry reach: the match counter is not configured")
	}
	var out []ExclusionMatch
	var err error
	if c, ok := s.exclusionMatches.(matchCounter); ok {
		out, err = c.ExclusionMatchCounts(ctx, tenantID, ds, items, parts)
	} else {
		out, err = s.exclusionMatches.ExclusionMatches(ctx, tenantID, ds, items)
	}
	if err != nil {
		return nil, err
	}
	if len(out) != len(items) {
		return nil, fmt.Errorf("scope entry reach: unexpected match count")
	}
	return out, nil
}

// TargetChangeAccess answers the caller's access to each entry of a page.
func (s *Service) TargetChangeAccess(ctx context.Context, tenantID string, targets []*scopedom.Target) ([]ChangeAccess, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	entries := make([]entryReach, len(targets))
	for i, t := range targets {
		entries[i] = targetReach(t)
	}
	return s.changeAccess(ctx, tid, entries)
}

// ExclusionChangeAccess is TargetChangeAccess for exclusions.
func (s *Service) ExclusionChangeAccess(ctx context.Context, tenantID string, exclusions []*scopedom.Exclusion) ([]ChangeAccess, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	entries := make([]entryReach, len(exclusions))
	for i, e := range exclusions {
		entries[i] = exclusionReach(e)
	}
	return s.changeAccess(ctx, tid, entries)
}

// correctableTarget reads an entry the caller may correct or withdraw, with
// their access to it.
func (s *Service) correctableTarget(ctx context.Context, tenantID, targetID string) (*scopedom.Target, ChangeAccess, error) {
	t, err := s.GetTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, ChangeNone, err
	}
	access, err := s.changeAccess(ctx, t.TenantID(), []entryReach{targetReach(t)})
	if err != nil {
		return nil, ChangeNone, err
	}
	if access[0] == ChangeNone {
		return nil, ChangeNone, ErrEntryNeedsFullAccess
	}
	return t, access[0], nil
}

// changeableTarget reads an entry the caller may change in any way.
func (s *Service) changeableTarget(ctx context.Context, tenantID, targetID string) (*scopedom.Target, error) {
	t, access, err := s.correctableTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}
	if access != ChangeAll {
		return nil, ErrEntryNeedsFullAccess
	}
	return t, nil
}

// checkUpdatedReach refuses an update that would make the entry reach assets
// the caller cannot see: turning on discovery, or a request of their own that
// the update would put into effect.
func (s *Service) checkUpdatedReach(ctx context.Context, t *scopedom.Target, access ChangeAccess, discovered bool) error {
	if access == ChangeOwnPending {
		if !t.IsPending() {
			return ErrEntryNeedsFullAccess
		}
		return nil
	}
	if discovered || !t.Discovery() {
		return nil
	}
	after, err := s.changeAccess(ctx, t.TenantID(), []entryReach{targetReach(t)})
	if err != nil {
		return err
	}
	if after[0] == ChangeNone {
		return ErrEntryNeedsFullAccess
	}
	return nil
}

// changeableExclusion reads an exclusion the caller may change in any way.
func (s *Service) changeableExclusion(ctx context.Context, tenantID, id shared.ID) (*scopedom.Exclusion, error) {
	return s.exclusionWith(ctx, tenantID, id, ChangeAll)
}

// removableExclusion reads an exclusion the caller may change in any way, or
// one they requested that waits for approval.
func (s *Service) removableExclusion(ctx context.Context, tenantID, id shared.ID) (*scopedom.Exclusion, error) {
	return s.exclusionWith(ctx, tenantID, id, ChangeAll, ChangeOwnPending)
}

func (s *Service) exclusionWith(ctx context.Context, tenantID, id shared.ID, enough ...ChangeAccess) (*scopedom.Exclusion, error) {
	e, err := s.exclusionRepo.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	access, err := s.changeAccess(ctx, tenantID, []entryReach{exclusionReach(e)})
	if err != nil {
		return nil, err
	}
	if !slices.Contains(enough, access[0]) {
		return nil, ErrEntryNeedsFullAccess
	}
	return e, nil
}

// listedTargets keeps the entries the caller's list shows: hiddenPrograms are
// the private programs they are not a member of.
func listedTargets(targets []*scopedom.Target, hiddenPrograms []string) []*scopedom.Target {
	if len(hiddenPrograms) == 0 {
		return targets
	}
	out := make([]*scopedom.Target, 0, len(targets))
	for _, t := range targets {
		if t == nil || inPrograms(t, hiddenPrograms) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func inPrograms(t *scopedom.Target, programs []string) bool {
	pid := t.ProgramID()
	return pid != nil && slices.Contains(programs, pid.String())
}
