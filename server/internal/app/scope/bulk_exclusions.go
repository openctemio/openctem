package scope

// Marking many inventory assets out of scope in one request (research/124,
// RFC-054 §15.8): exact names or a rule (a parent domain wildcard, an
// address range) become scope exclusions. Each item is an ordinary
// CreateExclusion (pattern validation, duplicates, the Strict approval rule,
// the signer ledger), so a batch never does more than the same exclusions
// added one by one. An exclusion only narrows what may be scanned; taking
// one away again (the undo) is the existing bulk delete, which needs a
// recent re-authentication because it widens scope.
//
// The preview counts, for each pattern, the caller's visible inventory
// assets it would match (Layer 2 data scope; a restricted caller never
// learns about assets outside it) and, for an address pattern, the names it
// also excludes because they resolve into it, or that it is a shared front
// end whose names stay in scans. It changes nothing.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CodeExclusionMatchTimeout is the error code of a count that ran out of time.
const CodeExclusionMatchTimeout = "SCOPE_EXCLUSION_MATCH_TIMEOUT"

// ErrExclusionMatchTimeout: counting the assets exclusions match ran out of
// time. The count runs before anything is written, so nothing was saved.
var ErrExclusionMatchTimeout = shared.NewDomainError(CodeExclusionMatchTimeout,
	"Counting the matching assets took too long, so nothing was saved. Try again, or use a narrower exclusion.", shared.ErrQueryTimeout)

// CodeExclusionCountTimeout is the error code of the same for a request that
// only reads.
const CodeExclusionCountTimeout = "SCOPE_EXCLUSION_COUNT_TIMEOUT"

// ErrExclusionCountTimeout is ErrExclusionMatchTimeout where nothing was to be
// saved: a preview, and the counts of the list.
var ErrExclusionCountTimeout = shared.NewDomainError(CodeExclusionCountTimeout,
	"Counting the matching assets took too long. Try again, or ask for fewer exclusions at once.", shared.ErrQueryTimeout)

// readOnly names a count that ran out of time in a request that only reads.
func readOnly(err error) error {
	if errors.Is(err, ErrExclusionMatchTimeout) {
		return ErrExclusionCountTimeout
	}
	return err
}

// MaxBulkExclusions bounds one bulk request (as a bulk add).
const MaxBulkExclusions = MaxBulkTargets

// bulkExclusionTypes are the exclusion kinds that describe inventory
// assets; path, finding_type and scanner exclusions need their own fields.
var bulkExclusionTypes = map[scopedom.ExclusionType]bool{
	scopedom.ExclusionTypeDomain: true, scopedom.ExclusionTypeSubdomain: true,
	scopedom.ExclusionTypeIPAddress: true, scopedom.ExclusionTypeIPRange: true,
	scopedom.ExclusionTypeCIDR: true, scopedom.ExclusionTypeURL: true,
	scopedom.ExclusionTypeRepository: true,
}

// BulkExclusionItem is one exclusion of a bulk request.
type BulkExclusionItem struct {
	ExclusionType string
	Pattern       string
}

// BulkExclusionsInput is a bulk request: the items and what they share.
type BulkExclusionsInput struct {
	TenantID  string
	Items     []BulkExclusionItem
	Reason    string
	CreatedBy string
	// Kind is why the items are out of scope (empty: do_not_scan) and
	// ExpiresAt their end date (nil: until re-included).
	Kind      string
	ExpiresAt *time.Time
	// ConfirmCritical: the caller confirmed closing critical-tier findings
	// (critical_closures.go).
	ConfirmCritical bool
}

// BulkExclusionOutcome is what happened to one item: Exclusion is the one it
// created, or Err why not (a *scopedom.DuplicateError names the existing
// exclusion).
type BulkExclusionOutcome struct {
	Item      BulkExclusionItem
	Exclusion *scopedom.Exclusion
	Err       error
}

// Bounds of a bulk exclusion request.
var (
	ErrBulkExclusionsEmpty   = shared.NewDomainError("BULK_EMPTY", "Add at least one exclusion", shared.ErrValidation)
	ErrBulkExclusionsTooMany = shared.NewDomainError("BULK_TOO_MANY", fmt.Sprintf("Add at most %d exclusions at once", MaxBulkExclusions), shared.ErrValidation)
	ErrBulkExclusionType     = shared.NewDomainError("EXCLUSION_TYPE_NOT_BULK", "Only domain, subdomain, address, range, CIDR, URL and repository exclusions can be added in bulk", shared.ErrValidation)
)

// bulkDefaultReason is recorded when the request gives none.
const bulkDefaultReason = "Marked out of scope from the inventory"

func checkBulkExclusions(tenantID string, items []BulkExclusionItem) (shared.ID, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return shared.ID{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	switch {
	case len(items) == 0:
		return shared.ID{}, ErrBulkExclusionsEmpty
	case len(items) > MaxBulkExclusions:
		return shared.ID{}, ErrBulkExclusionsTooMany
	}
	return tid, nil
}

// itemType parses an item's kind and keeps it to the bulk kinds.
func itemType(it BulkExclusionItem) (scopedom.ExclusionType, error) {
	t, err := scopedom.ParseExclusionType(it.ExclusionType)
	if err != nil {
		return "", err
	}
	if !bulkExclusionTypes[t] {
		return "", ErrBulkExclusionType
	}
	return t, nil
}

// CreateExclusions adds each item as a scope exclusion. A request-level
// error (bad tenant, no or too many items) writes nothing; otherwise every
// item has an outcome, in order. A repeated item is answered as a duplicate
// of the first.
func (s *Service) CreateExclusions(ctx context.Context, in BulkExclusionsInput) ([]BulkExclusionOutcome, error) {
	if _, err := checkBulkExclusions(in.TenantID, in.Items); err != nil {
		return nil, err
	}
	reason := in.Reason
	if reason == "" {
		reason = bulkDefaultReason
	}
	if err := s.checkBulkCriticalClosures(ctx, in); err != nil {
		return nil, err
	}
	ctx, tellWaiting := s.GatherWaitingNotices(ctx)
	defer tellWaiting()
	out := make([]BulkExclusionOutcome, 0, len(in.Items))
	for _, it := range in.Items {
		o := BulkExclusionOutcome{Item: it}
		if _, err := itemType(it); err != nil {
			o.Err = err
			out = append(out, o)
			continue
		}
		o.Exclusion, o.Err = s.CreateExclusion(ctx, CreateExclusionInput{
			TenantID: in.TenantID, ExclusionType: it.ExclusionType, Pattern: it.Pattern,
			Reason: reason, CreatedBy: in.CreatedBy, Origin: scopedom.OriginImport,
			Kind: in.Kind, ExpiresAt: in.ExpiresAt,
			// Checked for the whole request above.
			ConfirmCritical: true,
		})
		out = append(out, o)
	}
	return out, nil
}

// ExclusionMatch is how many of the caller's visible inventory assets a
// pattern matches, with up to ten of their names.
type ExclusionMatch struct {
	Matched int
	// OpenFindings is how many open findings those assets have: what a
	// permanent not_ours or retired exclusion would close.
	OpenFindings int
	// CriticalFindings is how many of those are in the critical tier
	// (critical severity, P0 or KEV): closing them needs a confirm
	// (critical_closures.go).
	CriticalFindings int
	// KeptOpenFindings is how many of those a person decided to keep open.
	KeptOpenFindings int
	// ClosedFindings is how many findings of those assets are closed as out
	// of scope (ExclusionAssetCounts only).
	ClosedFindings int
	Sample         []string
	// Names is how many of the caller's visible names (assets that are not
	// addresses) an address, range or CIDR pattern also excludes because
	// they resolve to an address inside it (AssetExclusionValues); shared
	// front ends never count (PropagatingAddresses). NameSample lists up to
	// ten of them.
	Names      int
	NameSample []string
	// OtherNames is how many more assets a name or repository pattern leaves
	// out because they had the name before, were merged with an asset that
	// had it, or record it as their host name (other_names.go).
	// OtherNameSample lists up to ten of their present names.
	OtherNames      int
	OtherNameSample []string
	// WholeSite: a URL pattern that covers a whole site. Web tools then leave
	// out every asset of its host (WebTargets): SiteTargets of them besides
	// Matched, SiteTargetSample up to ten.
	WholeSite        bool
	SiteTargets      int
	SiteTargetSample []string
}

// ExclusionMatchCounter counts the matches of patterns in the database
// (*postgres.ScopeCoverageRepository), within a data scope (nil: the whole
// tenant).
type ExclusionMatchCounter interface {
	ExclusionMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []BulkExclusionItem) ([]ExclusionMatch, error)
}

// SetExclusionMatches wires the bulk exclusion preview.
func (s *Service) SetExclusionMatches(c ExclusionMatchCounter) { s.exclusionMatches = c }

// ExclusionPreview is the preview of one item: what it would match, or why
// it would be refused (Err).
type ExclusionPreview struct {
	Item  BulkExclusionItem
	Match ExclusionMatch
	Err   error
	// ClosingNeedsFullAccess: the caller has limited data access and the
	// pattern is not exact, so as a not_ours or retired rule it would be
	// refused (ErrClosingRuleNeedsFullAccess).
	ClosingNeedsFullAccess bool
	// ClosingWaits: as such a rule it would wait for somebody with access to
	// all assets (checkClosingReach).
	ClosingWaits bool
	// HiddenAddress: it would wait only because of an asset on an address of
	// the name that the caller does not see.
	HiddenAddress bool
	// Edge is set when the pattern is a shared front end (an address, or a
	// range wholly inside, a provider's published shared range): the
	// exclusion stays on those addresses and no name behind them is
	// excluded with it.
	Edge *edgeaddr.Result
}

// patternEdge is the shared front end an address, range or CIDR exclusion
// names, or nil: every address of the pattern must be one
// (edgeaddr.SharedFrontEnd at both ends, one published range holding both).
func patternEdge(t scopedom.ExclusionType, pattern string) *edgeaddr.Result {
	switch t {
	case scopedom.ExclusionTypeIPAddress, scopedom.ExclusionTypeIPRange, scopedom.ExclusionTypeCIDR:
	default:
		return nil
	}
	rg, ok := ipset.Parse(pattern)
	if !ok {
		return nil
	}
	c := edgeaddr.Default()
	r := c.Range(rg.Lo, rg.Hi)
	_, loShared := c.SharedFrontEnd(rg.Lo.String())
	_, hiShared := c.SharedFrontEnd(rg.Hi.String())
	if !r.Shared() || r.Basis != edgeaddr.BasisRange || !loShared || !hiShared {
		return nil
	}
	return &r
}

// PreviewExclusions answers, per item, how many of the caller's visible
// inventory assets the exclusion would match, and refuses the items a bulk
// add would refuse for their kind or pattern. Nothing is written. Without
// the data scope resolver the preview is refused (fail closed).
func (s *Service) PreviewExclusions(ctx context.Context, tenantID string, items []BulkExclusionItem) ([]ExclusionPreview, error) {
	tid, err := checkBulkExclusions(tenantID, items)
	if err != nil {
		return nil, err
	}
	if s.exclusionMatches == nil || s.dataScope == nil {
		return nil, fmt.Errorf("exclusion preview is not configured")
	}
	ds, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	out := make([]ExclusionPreview, len(items))
	valid := make([]BulkExclusionItem, 0, len(items))
	at := make([]int, 0, len(items))
	for i, it := range items {
		out[i].Item = it
		t, err := itemType(it)
		if err == nil {
			_, err = scopedom.NewExclusion(tid, t, it.Pattern, bulkDefaultReason, nil, "")
		}
		if err != nil {
			out[i].Err = err
			continue
		}
		out[i].ClosingNeedsFullAccess = ds.Restricted() && !isExactClosingRule(t, it.Pattern)
		out[i].Edge = patternEdge(t, it.Pattern)
		valid = append(valid, BulkExclusionItem{ExclusionType: string(t), Pattern: it.Pattern})
		at = append(at, i)
	}
	if len(valid) == 0 {
		return out, nil
	}
	reach := make([]entryReach, len(valid))
	for k, it := range valid {
		reach[k] = entryReach{kind: scopedom.ExclusionType(it.ExclusionType), pattern: it.Pattern, exclusion: true}
	}
	check := s.newReachCheck(tid, reach)
	access, err := check.within(ctx, ds)
	if err != nil {
		return nil, readOnly(err)
	}
	for k, i := range at {
		out[i].ClosingWaits = !out[i].ClosingNeedsFullAccess && access[k] != ChangeAll
		out[i].HiddenAddress = out[i].ClosingWaits && check.onlyAddress[k]
	}
	matches, err := s.exclusionMatches.ExclusionMatches(ctx, tid, ds, valid)
	if err != nil {
		return nil, readOnly(err)
	}
	for k, i := range at {
		if k < len(matches) {
			out[i].Match = matches[k]
		}
	}
	return out, nil
}
