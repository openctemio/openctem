// Package datascope enforces the Layer 2 (group) data scope: which assets,
// and so which findings and other asset-bound rows, a member may see and
// change.
//
// The scope rows live in user_accessible_assets. Who is restricted:
//
//   - owners and internal calls with no user are never restricted;
//     administrators and holders of a has_full_data_access role see every
//     asset except the program-only assets of private bug-bounty programs
//     they are not a member of (RFC-065 §15.3; DataScope.Unrestricted);
//   - every other member sees only the assets of their scope rows, and a
//     member with no scope row sees nothing (fail closed). There is no
//     per-organization "see everything" mode any more (owner decision D2,
//     research doc 15 L-04; its column was dropped by migration 001483).
//
// Every service that reads or writes an asset-bound row by id, or lists
// such rows indirectly, goes through one Enforcer instead of repeating the
// check. Out-of-scope by-id access returns shared.ErrNotFound, never a
// forbidden error, so the response does not confirm the row exists.
package datascope

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ErrInactivePrincipal is returned when the user a job acts for is not an
// active member (disabled or offboarded) or not an active account. Callers
// refuse (fail closed); nothing runs on behalf of a person who left.
var ErrInactivePrincipal = fmt.Errorf("%w: the acting member is not active", shared.ErrForbidden)

// ErrNotConfigured: a read that must follow the viewer's data scope reached an
// enforcer that was never wired.
var ErrNotConfigured = errors.New("data scope enforcer not configured")

// Caller is the identity a request acts as.
type Caller struct {
	UserID  string
	IsAdmin bool
	// IsOwner: the caller owns the tenant. Owners see private program
	// assets without being program members.
	IsOwner bool
	// APIKey marks a request authenticated with an API key. A key never
	// inherits its holder's full-data role: full data through a key needs an
	// explicit full-data key (research doc 15, §5.7), not built yet.
	APIKey bool
	// FollowsPerson marks a delegated connection whose rights follow its
	// person (never an API key). Its data scope is still narrowed by APIKey;
	// it only counts as the person where the person's own work is concerned:
	// reporting a fix through a task they hold.
	FollowsPerson bool
}

// CallerFunc reads the acting caller from a request context. It is wired at
// the composition root to the HTTP auth accessors, so the admin decision is
// whatever the auth layer decided for this request. A context with no user
// (background jobs, sensors) yields an empty Caller, which is unrestricted.
type CallerFunc func(ctx context.Context) Caller

// AdminLookup decides whether a user administers a tenant when there is no
// request context to ask (for example a WebSocket subscription).
type AdminLookup func(ctx context.Context, tenantID, userID shared.ID) (bool, error)

// OwnerLookup decides whether a user owns a tenant when there is no request
// context to ask.
type OwnerLookup func(ctx context.Context, tenantID, userID shared.ID) (bool, error)

// Repository is the storage the enforcer needs.
type Repository interface {
	// MayActNow reports whether work may still be done as the user without a
	// session of theirs: an active member with an active account, before the
	// end of their membership, who holds a role (a service account may hold
	// none).
	MayActNow(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	// AssetIDsInScope returns the subset of assetIDs the user has a scope row for.
	AssetIDsInScope(ctx context.Context, tenantID, userID shared.ID, assetIDs []shared.ID) ([]shared.ID, error)
	// FindingAssetID returns the asset of a finding in the tenant, or
	// shared.ErrNotFound.
	FindingAssetID(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error)
	// HasFullDataRole reports whether the user holds, in the tenant, a role
	// with has_full_data_access (the system Owner and Administrator roles,
	// and any custom role such as a Global Reader).
	HasFullDataRole(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	// FindingIDsInScope returns the subset of findingIDs (in the tenant) whose
	// asset the user has a scope row for.
	FindingIDsInScope(ctx context.Context, tenantID, userID shared.ID, findingIDs []shared.ID) ([]shared.ID, error)
	// AssetIDsInTenant returns the subset of assetIDs that are live (not
	// soft-deleted) assets of the tenant.
	AssetIDsInTenant(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) ([]shared.ID, error)
	// HasHiddenAssets reports whether any asset of the tenant is hidden
	// from the user (a program-only asset of private programs the user is
	// not a member of).
	HasHiddenAssets(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	// AssetIDsVisible returns the subset of assetIDs that are not hidden
	// from the user.
	AssetIDsVisible(ctx context.Context, tenantID, userID shared.ID, assetIDs []shared.ID) ([]shared.ID, error)
	// FindingIDsVisible returns the subset of findingIDs (in the tenant)
	// whose asset is not hidden from the user.
	FindingIDsVisible(ctx context.Context, tenantID, userID shared.ID, findingIDs []shared.ID) ([]shared.ID, error)
}

// Enforcer resolves and enforces the caller's data scope. A nil *Enforcer is
// valid and never restricts, so services that were not wired keep working.
type Enforcer struct {
	repo        Repository
	caller      CallerFunc
	adminLookup AdminLookup
	ownerLookup OwnerLookup
	aggregate   func(ctx context.Context) bool
	logger      *logger.Logger
}

// New creates an Enforcer.
func New(repo Repository, caller CallerFunc, log *logger.Logger) *Enforcer {
	if log == nil {
		log = logger.NewNop()
	}
	return &Enforcer{repo: repo, caller: caller, logger: log.With("component", "datascope")}
}

// SetAdminLookup wires the admin decision used when there is no request
// context (ForUser). Without it, ForUser treats every user as a member.
func (e *Enforcer) SetAdminLookup(fn AdminLookup) {
	if e != nil {
		e.adminLookup = fn
	}
}

// SetOwnerLookup wires the owner decision used when there is no request
// context (ForUser). Without it, ForUser treats no user as an owner, so
// private program assets stay hidden (fail closed).
func (e *Enforcer) SetOwnerLookup(fn OwnerLookup) {
	if e != nil {
		e.ownerLookup = fn
	}
}

// SetAggregateCheck wires the decision "this caller may see organization
// totals" (the dashboards:org:view permission). Unset, nobody does.
func (e *Enforcer) SetAggregateCheck(fn func(ctx context.Context) bool) {
	if e != nil {
		e.aggregate = fn
	}
}

// AggregateViewer reports whether the caller may see organization totals
// whatever their data scope (the dashboards:org:view permission).
func (e *Enforcer) AggregateViewer(ctx context.Context) bool {
	return e != nil && e.aggregate != nil && e.aggregate(ctx)
}

// ViewerScope is the scope a dashboard figure is counted over: the caller's
// data scope, except that a restricted caller holding the aggregate
// permission is counted over the organization (nil scope, orgWide true).
// A nil scope with orgWide false is an unrestricted caller. A figure that
// cannot be computed per scope refuses when scope.Restricted().
//
// It fails closed: an unwired enforcer is an error (ErrNotConfigured), never
// an organization-wide count.
func (e *Enforcer) ViewerScope(ctx context.Context, tenantID shared.ID) (scope *shared.DataScope, orgWide bool, err error) {
	scope, err = e.ResolveStrict(ctx, tenantID)
	if err != nil || !scope.Restricted() {
		return scope, false, err
	}
	if e.AggregateViewer(ctx) {
		return nil, true, nil
	}
	return scope, false, nil
}

// WithFindingViewer records, from the authenticated principal, who reads
// finding rows through a metrics surface that builds its own SQL, so the
// repository ANDs the findings list's pentest member-visibility rule for
// everyone who is not an administrator. It fails closed: an API key without
// a user, a context with no caller, or an unwired enforcer is a viewer with
// no campaign membership (the zero id), never an unfiltered read.
func (e *Enforcer) WithFindingViewer(ctx context.Context) context.Context {
	c := e.CallerOf(ctx)
	// An empty or unparseable user id is the zero id: a member of no campaign.
	uid, _ := shared.IDFromString(c.UserID)
	return shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: uid, Admin: c.IsAdmin && !c.APIKey})
}

// CallerOf returns the caller of a request context (empty when unwired).
func (e *Enforcer) CallerOf(ctx context.Context) Caller {
	if e == nil || e.caller == nil {
		return Caller{}
	}
	return e.caller(ctx)
}

// CallerUserID is the user a request acts as ("" for none).
func (e *Enforcer) CallerUserID(ctx context.Context) string { return e.CallerOf(ctx).UserID }

// Resolve returns the data scope of the request's caller in tenantID, or nil
// when the caller is unrestricted.
func (e *Enforcer) Resolve(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error) {
	return e.ResolveFor(ctx, tenantID, e.CallerOf(ctx))
}

// ResolveStrict is Resolve for a read made on behalf of a caller that must
// never fall back to "unrestricted" because the enforcer is not wired: an
// unwired enforcer is an error (ErrNotConfigured).
func (e *Enforcer) ResolveStrict(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error) {
	if e == nil || e.repo == nil {
		return nil, ErrNotConfigured
	}
	return e.Resolve(ctx, tenantID)
}

// ResolveForStrict is ResolveFor for a read on behalf of a person that must
// never fall back to "unrestricted" because the enforcer is not wired (a
// background job computing for a stored user): an unwired enforcer is an
// error (ErrNotConfigured).
func (e *Enforcer) ResolveForStrict(ctx context.Context, tenantID shared.ID, c Caller) (*shared.DataScope, error) {
	if e == nil || e.repo == nil {
		return nil, ErrNotConfigured
	}
	return e.ResolveFor(ctx, tenantID, c)
}

// Resolution is how a caller's data scope resolved. A nil scope alone does
// not say whether the caller sees the whole tenant or whether nothing could
// be decided; request paths that must fail closed read the kind.
type Resolution uint8

const (
	// ResolutionNone: nothing was resolved (no enforcer, or neither a user
	// nor an API key). Only internal work may read this as "whole tenant";
	// a request caller is refused.
	ResolutionNone Resolution = iota
	// ResolutionScoped: the returned scope applies (scope rows, an empty
	// scope for a user-less API key, or every asset but private program
	// assets).
	ResolutionScoped
	// ResolutionUnrestricted: the caller sees the whole tenant by right (an
	// owner, or an administrator or has_full_data_access role holder with no
	// hidden program assets). The scope is nil.
	ResolutionUnrestricted
)

// ResolveFor is Resolve for an explicit caller. Within a request that
// carries the request memo (WithRequestMemo) the answer is computed once per
// tenant and caller. A nil scope means unrestricted or unresolved; callers
// that must tell the two apart use ResolveForKind.
func (e *Enforcer) ResolveFor(ctx context.Context, tenantID shared.ID, c Caller) (*shared.DataScope, error) {
	s, _, err := e.ResolveForKind(ctx, tenantID, c)
	return s, err
}

// ResolveForKind is ResolveFor with the kind of the answer: a caller that
// sees the whole tenant by right (ResolutionUnrestricted) is told apart from
// one whose scope could not be resolved (ResolutionNone).
func (e *Enforcer) ResolveForKind(ctx context.Context, tenantID shared.ID, c Caller) (*shared.DataScope, Resolution, error) {
	if e == nil || e.repo == nil {
		return nil, ResolutionNone, nil
	}
	m := memoOf(ctx)
	if m == nil {
		return e.resolveFor(ctx, tenantID, c)
	}
	k := scopeKey{tenant: tenantID, caller: c}
	if s, kind, ok := m.scope(k); ok {
		return s, kind, nil
	}
	s, kind, err := e.resolveFor(ctx, tenantID, c)
	if err != nil {
		return nil, ResolutionNone, err
	}
	m.putScope(k, s, kind)
	return s, kind, nil
}

// resolveFor decides the scope of an explicit caller (no memo).
func (e *Enforcer) resolveFor(ctx context.Context, tenantID shared.ID, c Caller) (*shared.DataScope, Resolution, error) {
	// An API key with no user (a legacy organization key) is not an internal
	// call: it resolves to a scope with no rows, so it reads nothing scoped.
	// Only a context with neither a user nor an API key is trusted as
	// internal.
	if c.APIKey && c.UserID == "" {
		return &shared.DataScope{TenantID: tenantID}, ResolutionScoped, nil
	}
	if c.UserID == "" {
		return nil, ResolutionNone, nil
	}
	if c.IsOwner {
		return nil, ResolutionUnrestricted, nil
	}
	userID, err := shared.IDFromString(c.UserID)
	if err != nil {
		// An unparseable acting user cannot be matched to any scope row.
		return nil, ResolutionNone, fmt.Errorf("%w: invalid acting user", shared.ErrNotFound)
	}
	// An administrator, and a role with has_full_data_access (the Layer 2
	// bypass, owner decision D3), see every asset of the tenant whatever
	// their group rows say, except the private program assets of programs
	// they are not a member of. A lookup error restricts (fail closed).
	full := c.IsAdmin
	if !full && !c.APIKey {
		f, ferr := e.repo.HasFullDataRole(ctx, tenantID, userID)
		if ferr != nil {
			return nil, ResolutionNone, fmt.Errorf("resolve full data access: %w", ferr)
		}
		full = f
	}
	if full {
		hidden, herr := e.repo.HasHiddenAssets(ctx, tenantID, userID)
		if herr != nil {
			return nil, ResolutionNone, fmt.Errorf("resolve private program assets: %w", herr)
		}
		if hidden {
			return &shared.DataScope{TenantID: tenantID, UserID: userID, Unrestricted: true}, ResolutionScoped, nil
		}
		return nil, ResolutionUnrestricted, nil
	}
	// Every other member is restricted to their scope rows; no row means
	// nothing (fail closed, in every organization).
	return &shared.DataScope{TenantID: tenantID, UserID: userID}, ResolutionScoped, nil
}

// FullData reports whether actingUserID holds a has_full_data_access role in
// the tenant (false for an API-key request, an empty user, or no
// repository; an unparseable user is an error). The older list paths use it
// to apply the same bypass as ResolveFor.
func (e *Enforcer) FullData(ctx context.Context, tenantID shared.ID, actingUserID string) (bool, error) {
	if e == nil || e.repo == nil || actingUserID == "" || e.CallerOf(ctx).APIKey {
		return false, nil
	}
	userID, err := shared.IDFromString(actingUserID)
	if err != nil {
		// Refuse rather than fall through: a caller that cannot be matched
		// to a user must not reach any path that skips the scope.
		return false, fmt.Errorf("%w: invalid acting user", shared.ErrNotFound)
	}
	return e.repo.HasFullDataRole(ctx, tenantID, userID)
}

// HoldsFullDataRole reports whether the person userID holds a
// has_full_data_access role in the tenant, whatever credential the request
// came with: a fact about the person (what they see in the web console),
// not a decision about the request. It never widens a read; a delegated
// credential's reads stay on its own scope (FullData, ResolveFor). The MCP
// tools use it only to say how much of the organization a connection does
// not read.
func (e *Enforcer) HoldsFullDataRole(ctx context.Context, tenantID shared.ID, userID string) (bool, error) {
	if e == nil || e.repo == nil || userID == "" {
		return false, nil
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return false, fmt.Errorf("%w: invalid user", shared.ErrNotFound)
	}
	return e.repo.HasFullDataRole(ctx, tenantID, uid)
}

// ResolveActing is Resolve for the older services that are handed the acting
// user and the admin flag instead of reading the request: the same decision
// (admin, full-data role, scope rows), so every path agrees. The
// API-key marker still comes from the request.
func (e *Enforcer) ResolveActing(ctx context.Context, tenantID shared.ID, actingUserID string, isAdmin bool) (*shared.DataScope, error) {
	c := e.CallerOf(ctx)
	// Owner visibility (private program assets) is the request caller's
	// only: an acting user who is not the caller is never treated as owner.
	return e.ResolveFor(ctx, tenantID, Caller{UserID: actingUserID, IsAdmin: isAdmin,
		IsOwner: c.IsOwner && c.UserID == actingUserID, APIKey: c.APIKey})
}

// ForUser resolves the scope of a user outside a request (no auth context),
// using the admin lookup. Fails closed: a lookup error restricts.
func (e *Enforcer) ForUser(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error) {
	if e == nil {
		return nil, nil
	}
	c, err := e.storedCaller(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	return e.ResolveFor(ctx, tenantID, c)
}

// AssertMayAct refuses (ErrInactivePrincipal) work done as a person who may
// not act now. Everything the enforcer decides about a stored person passes
// it (storedCaller); a job that reads no data scope asks it itself.
func (e *Enforcer) AssertMayAct(ctx context.Context, tenantID, userID shared.ID) error {
	if e == nil || e.repo == nil {
		return ErrNotConfigured
	}
	may, err := e.repo.MayActNow(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if !may {
		return ErrInactivePrincipal
	}
	return nil
}

// StoredCaller is a stored person as a caller, with the roles they hold now,
// for a job that needs to know them besides the data scope.
func (e *Enforcer) StoredCaller(ctx context.Context, tenantID, userID shared.ID) (Caller, error) {
	return e.storedCaller(ctx, tenantID, userID)
}

// storedCaller is a stored person as a caller, with the roles they hold now.
// It is the one way from a stored person to a data scope, so no caller can
// leave out whether the person may still act.
func (e *Enforcer) storedCaller(ctx context.Context, tenantID, userID shared.ID) (Caller, error) {
	if err := e.AssertMayAct(ctx, tenantID, userID); err != nil {
		return Caller{}, err
	}
	isAdmin, isOwner := false, false
	if e.adminLookup != nil {
		admin, err := e.adminLookup(ctx, tenantID, userID)
		if err != nil {
			return Caller{}, fmt.Errorf("resolve admin: %w", err)
		}
		isAdmin = admin
	}
	if isAdmin && e.ownerLookup != nil {
		owner, err := e.ownerLookup(ctx, tenantID, userID)
		if err != nil {
			return Caller{}, fmt.Errorf("resolve owner: %w", err)
		}
		isOwner = owner
	}
	return Caller{UserID: userID.String(), IsAdmin: isAdmin, IsOwner: isOwner}, nil
}

// InScope reports whether assetID is inside scope. A nil scope admits all.
func (e *Enforcer) InScope(ctx context.Context, scope *shared.DataScope, assetID shared.ID) (bool, error) {
	if scope == nil {
		return true, nil
	}
	if e == nil || e.repo == nil {
		return false, nil
	}
	m := memoOf(ctx)
	k := inScopeKey{tenant: scope.TenantID, user: scope.UserID, unrestricted: scope.Unrestricted, asset: assetID}
	if m != nil && m.isInScope(k) {
		return true, nil
	}
	ids, err := e.assetIDsIn(ctx, scope, []shared.ID{assetID})
	if err != nil {
		return false, err
	}
	if len(ids) != 1 {
		return false, nil
	}
	if m != nil {
		m.putInScope(k)
	}
	return true, nil
}

// assetIDsIn is the subset of assetIDs inside a non-nil scope: not hidden
// for an Unrestricted scope, in the scope rows (and not hidden) otherwise.
func (e *Enforcer) assetIDsIn(ctx context.Context, scope *shared.DataScope, assetIDs []shared.ID) ([]shared.ID, error) {
	if scope.Unrestricted {
		return e.repo.AssetIDsVisible(ctx, scope.TenantID, scope.UserID, assetIDs)
	}
	return e.repo.AssetIDsInScope(ctx, scope.TenantID, scope.UserID, assetIDs)
}

// AssertAsset returns shared.ErrNotFound unless the request's caller may see
// the asset. Any error while checking also denies (fail closed).
func (e *Enforcer) AssertAsset(ctx context.Context, tenantID, assetID shared.ID) error {
	return e.memoVerdict(ctx, verdictAsset, tenantID, assetID, func() error {
		scope, err := e.Resolve(ctx, tenantID)
		if err != nil {
			e.logger.Warn("data scope check failed", "error", err)
			return shared.ErrNotFound
		}
		return e.assertIn(ctx, scope, assetID)
	})
}

// AssertOptionalAsset is AssertAsset for a row whose asset is optional (an
// exposure, a leaked credential), with the rule the list queries apply to
// such a row (filterspec.ScopeSQL on a NULL asset column): a row with no
// asset is in no one's asset scope, so a restricted member never sees it,
// and it is on no hidden asset, so a caller whose scope is not restricted
// (an owner, an administrator or a full-data role, also when private
// program assets are hidden from them) does. A row with an asset is
// AssertAsset. Any error while resolving the scope denies (fail closed).
func (e *Enforcer) AssertOptionalAsset(ctx context.Context, tenantID shared.ID, assetID *shared.ID) error {
	if assetID != nil && !assetID.IsZero() {
		return e.AssertAsset(ctx, tenantID, *assetID)
	}
	scope, err := e.Resolve(ctx, tenantID)
	if err != nil {
		e.logger.Warn("data scope check failed", "error", err)
		return shared.ErrNotFound
	}
	if scope.Restricted() {
		return shared.ErrNotFound
	}
	return nil
}

// AssertAssetRef is the check for an asset id a caller supplies to be
// written onto a row (a finding, a component link, ...). It returns
// shared.ErrNotFound unless the asset is a live asset of the tenant AND the
// request's caller may see it. Unlike AssertAsset it checks the tenant for
// unrestricted callers too, because a foreign or unknown id must never be
// stored, whoever sends it; both cases get the same error, so the answer is
// no existence oracle. Any error while checking also denies (fail closed).
func (e *Enforcer) AssertAssetRef(ctx context.Context, tenantID, assetID shared.ID) error {
	if e == nil || e.repo == nil || assetID.IsZero() {
		return shared.ErrNotFound
	}
	ids, err := e.repo.AssetIDsInTenant(ctx, tenantID, []shared.ID{assetID})
	if err != nil {
		e.logger.Warn("asset tenant check failed", "error", err)
		return shared.ErrNotFound
	}
	if len(ids) != 1 {
		return shared.ErrNotFound
	}
	return e.AssertAsset(ctx, tenantID, assetID)
}

// FilterAssetRefs is AssertAssetRef for a batch of asset ids, resolved with
// at most three queries: the predicate admits an id only when it is a live
// asset of the tenant AND the request's caller may see it. Use it where a
// bulk write drops refused items instead of failing the whole request. An
// unwired enforcer admits nothing (fail closed); a lookup error is returned
// and the caller must refuse.
func (e *Enforcer) FilterAssetRefs(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (func(shared.ID) bool, error) {
	if e == nil || e.repo == nil {
		return func(shared.ID) bool { return false }, nil
	}
	ids := dedupe(assetIDs) // also drops zero ids
	if len(ids) == 0 {
		return func(shared.ID) bool { return false }, nil
	}
	inTenant, err := e.repo.AssetIDsInTenant(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("asset tenant check: %w", err)
	}
	if len(inTenant) == 0 {
		return func(shared.ID) bool { return false }, nil
	}
	inScope, err := e.FilterForCaller(ctx, tenantID, inTenant)
	if err != nil {
		return nil, err
	}
	tenantSet := setOf(inTenant)
	return func(id shared.ID) bool { return tenantSet(id) && inScope(id) }, nil
}

// AssertFinding is AssertAsset for the asset a finding belongs to. A finding
// that does not exist in the tenant is also ErrNotFound.
func (e *Enforcer) AssertFinding(ctx context.Context, tenantID, findingID shared.ID) error {
	return e.memoVerdict(ctx, verdictFinding, tenantID, findingID, func() error {
		scope, err := e.Resolve(ctx, tenantID)
		if err != nil {
			e.logger.Warn("data scope check failed", "error", err)
			return shared.ErrNotFound
		}
		return e.assertFindingIn(ctx, scope, tenantID, findingID)
	})
}

// AssertFindingCampaignForUser is AssertFindingCampaign for a user outside a
// request, read again at every call. Without the means to check it refuses.
func (e *Enforcer) AssertFindingCampaignForUser(ctx context.Context, tenantID, userID, findingID shared.ID) error {
	if e == nil || e.repo == nil {
		return ErrNotConfigured
	}
	r, ok := e.repo.(PentestAccessReader)
	if !ok {
		return ErrNotConfigured
	}
	admin, err := e.IsAdmin(ctx, tenantID, userID)
	if err != nil {
		e.logger.Warn("pentest campaign check failed", "error", err)
		return shared.ErrNotFound
	}
	if admin {
		return nil
	}
	return e.findingCampaignCheck(ctx, r, Caller{UserID: userID.String()}, tenantID, findingID)
}

// AssertFindingForUser is AssertFinding for a user outside a request.
func (e *Enforcer) AssertFindingForUser(ctx context.Context, tenantID, userID, findingID shared.ID) error {
	scope, err := e.ForUser(ctx, tenantID, userID)
	if err != nil {
		e.logger.Warn("data scope check failed", "error", err)
		return shared.ErrNotFound
	}
	return e.assertFindingIn(ctx, scope, tenantID, findingID)
}

func (e *Enforcer) assertFindingIn(ctx context.Context, scope *shared.DataScope, tenantID, findingID shared.ID) error {
	if scope == nil {
		return nil
	}
	// A restricted caller sees a finding on an in-scope asset or assigned to
	// them (FindingIDsInScope), in one query.
	if !scope.Unrestricted {
		ids, err := e.repo.FindingIDsInScope(ctx, tenantID, scope.UserID, []shared.ID{findingID})
		if err != nil {
			e.logger.Warn("data scope finding check failed", "error", err)
			return shared.ErrNotFound
		}
		if len(ids) != 1 {
			return shared.ErrNotFound
		}
		return nil
	}
	assetID, err := e.repo.FindingAssetID(ctx, tenantID, findingID)
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			e.logger.Warn("data scope finding lookup failed", "error", err)
		}
		return shared.ErrNotFound
	}
	return e.assertIn(ctx, scope, assetID)
}

func (e *Enforcer) assertIn(ctx context.Context, scope *shared.DataScope, assetID shared.ID) error {
	ok, err := e.InScope(ctx, scope, assetID)
	if err != nil {
		e.logger.Warn("data scope asset check failed", "error", err)
		return shared.ErrNotFound
	}
	if !ok {
		return shared.ErrNotFound
	}
	return nil
}

// Filter returns a predicate that admits the asset ids in scope, resolved
// with one query over assetIDs. A nil scope admits everything.
func (e *Enforcer) Filter(ctx context.Context, scope *shared.DataScope, assetIDs []shared.ID) (func(shared.ID) bool, error) {
	if scope == nil {
		return func(shared.ID) bool { return true }, nil
	}
	if e == nil || e.repo == nil || len(assetIDs) == 0 {
		return func(shared.ID) bool { return false }, nil
	}
	in, err := e.assetIDsIn(ctx, scope, dedupe(assetIDs))
	if err != nil {
		return nil, fmt.Errorf("filter by data scope: %w", err)
	}
	return setOf(in), nil
}

func setOf(ids []shared.ID) func(shared.ID) bool {
	set := make(map[shared.ID]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return func(id shared.ID) bool {
		_, ok := set[id]
		return ok
	}
}

// FilterFindings returns a predicate that admits the finding ids whose asset
// is in scope, resolved with one query. A nil scope admits everything.
func (e *Enforcer) FilterFindings(ctx context.Context, scope *shared.DataScope, findingIDs []shared.ID) (func(shared.ID) bool, error) {
	if scope == nil {
		return func(shared.ID) bool { return true }, nil
	}
	if e == nil || e.repo == nil || len(findingIDs) == 0 {
		return func(shared.ID) bool { return false }, nil
	}
	var in []shared.ID
	var err error
	if scope.Unrestricted {
		in, err = e.repo.FindingIDsVisible(ctx, scope.TenantID, scope.UserID, dedupe(findingIDs))
	} else {
		in, err = e.repo.FindingIDsInScope(ctx, scope.TenantID, scope.UserID, dedupe(findingIDs))
	}
	if err != nil {
		return nil, fmt.Errorf("filter findings by data scope: %w", err)
	}
	return setOf(in), nil
}

// HasActor reports whether the request context carries a user to act as (a
// member, or an administrator). Without one CanActOnAssets answers "the
// system, unrestricted": a path that must act for a person asks first.
func (e *Enforcer) HasActor(ctx context.Context) bool {
	c := e.CallerOf(ctx)
	return c.UserID != "" || c.IsAdmin
}

// CanActOnAssets is the one check of "may this actor act on (scan, probe)
// these assets". The actor is the request's caller; without a user in the
// context (a scheduled run) it is fallbackUser, resolved like ForUser; with
// neither it is the system, which is unrestricted. unrestricted reports that
// the actor may act on every asset of the tenant (an administrator, a
// full-data role, or the system). Any lookup error
// is returned, and the caller must refuse (fail closed).
func (e *Enforcer) CanActOnAssets(ctx context.Context, tenantID shared.ID, fallbackUser *shared.ID, assetIDs []shared.ID) (canAct func(shared.ID) bool, unrestricted bool, err error) {
	var scope *shared.DataScope
	c := e.CallerOf(ctx)
	switch {
	case c.UserID != "" || c.IsAdmin:
		scope, err = e.ResolveFor(ctx, tenantID, c)
	case fallbackUser != nil && !fallbackUser.IsZero():
		scope, err = e.ForUser(ctx, tenantID, *fallbackUser)
	}
	if err != nil {
		return nil, false, fmt.Errorf("resolve act scope: %w", err)
	}
	if !scope.Restricted() {
		// Hiding private program assets is about what one sees, not what
		// an administrator may act on.
		return func(shared.ID) bool { return true }, true, nil
	}
	pred, err := e.Filter(ctx, scope, assetIDs)
	if err != nil {
		return nil, false, err
	}
	return pred, false, nil
}

// Delegable returns a predicate admitting the assets the request's caller
// may hand to others (assign to a group, grant, add a member to a group that
// holds them). Owner decision D13 (research doc 15 L-09): a caller can only
// delegate scope they hold themselves. An unrestricted caller (admin,
// full-data role, internal call) may delegate any asset of the tenant; that is the second
// return value.
func (e *Enforcer) Delegable(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (func(shared.ID) bool, bool, error) {
	scope, err := e.Resolve(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	if !scope.Restricted() {
		return func(shared.ID) bool { return true }, true, nil
	}
	admit, err := e.Filter(ctx, scope, assetIDs)
	return admit, false, err
}

// FullDataCaller reports whether the request's caller has full data access:
// an admin, a holder of a has_full_data_access role (not through an API key),
// or an internal call with no user. Changes that widen the caller's own
// scope (adding themselves to a group) need it.
func (e *Enforcer) FullDataCaller(ctx context.Context, tenantID shared.ID) (bool, error) {
	c := e.CallerOf(ctx)
	if c.APIKey && c.UserID == "" {
		return false, nil
	}
	if c.IsAdmin || c.UserID == "" {
		return true, nil
	}
	return e.FullData(ctx, tenantID, c.UserID)
}

// ErrActOutOfScope is returned by RequireActOnAssets / RequireActOnFindings
// when the caller may not act on every asset (or finding) a shared object is
// linked to.
var ErrActOutOfScope = fmt.Errorf("%w: the object is linked to assets outside your data scope", shared.ErrForbidden)

// RequireActOnAssets is the rule for changing or deleting an object that
// feeds the risk of the assets it links (a business service, a compensating
// control): a caller restricted to their scope rows needs every linked asset
// inside it, otherwise ErrActOutOfScope. Unrestricted callers pass; a nil
// enforcer never restricts. A lookup error also refuses.
func (e *Enforcer) RequireActOnAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) error {
	if e == nil || e.repo == nil || len(assetIDs) == 0 {
		return nil
	}
	scope, err := e.Resolve(ctx, tenantID)
	if err != nil {
		return err
	}
	if !scope.Restricted() {
		return nil
	}
	admit, err := e.Filter(ctx, scope, assetIDs)
	if err != nil {
		return err
	}
	for _, id := range assetIDs {
		if !admit(id) {
			return ErrActOutOfScope
		}
	}
	return nil
}

// RequireActOnFindings is RequireActOnAssets for the findings an object is
// linked to (the asset of each finding must be in scope).
func (e *Enforcer) RequireActOnFindings(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) error {
	if e == nil || e.repo == nil || len(findingIDs) == 0 {
		return nil
	}
	scope, err := e.Resolve(ctx, tenantID)
	if err != nil {
		return err
	}
	if !scope.Restricted() {
		return nil
	}
	admit, err := e.FilterFindings(ctx, scope, findingIDs)
	if err != nil {
		return err
	}
	for _, id := range findingIDs {
		if !admit(id) {
			return ErrActOutOfScope
		}
	}
	return nil
}

// FindingInScope reports whether a finding is inside scope: its asset is,
// or the scope is restricted to a member and the finding is assigned to that
// member (being the assignee grants view of the assigned finding, never of
// its asset or other findings), its asset not hidden from them. A nil scope
// admits all. It is the by-object form of filterspec.AssigneeScopeSQL.
func (e *Enforcer) FindingInScope(ctx context.Context, scope *shared.DataScope, assetID shared.ID, assignedTo *shared.ID) (bool, error) {
	ok, err := e.InScope(ctx, scope, assetID)
	if err != nil || ok || !scope.Restricted() || assignedTo == nil || *assignedTo != scope.UserID {
		return ok, err
	}
	if assetID.IsZero() {
		return true, nil
	}
	return e.InScope(ctx, &shared.DataScope{TenantID: scope.TenantID, UserID: scope.UserID, Unrestricted: true}, assetID)
}

// FindingFilterForCaller is FindingInScope for a batch: a predicate over a
// finding's (asset, assignee) for the request's caller, resolved with at most
// two queries over assetIDs.
func (e *Enforcer) FindingFilterForCaller(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (func(assetID shared.ID, assignedTo *shared.ID) bool, error) {
	scope, err := e.Resolve(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return e.FindingFilter(ctx, scope, assetIDs)
}

// FindingFilter is FindingFilterForCaller for a scope that is resolved.
func (e *Enforcer) FindingFilter(ctx context.Context, scope *shared.DataScope, assetIDs []shared.ID) (func(assetID shared.ID, assignedTo *shared.ID) bool, error) {
	inScope, err := e.Filter(ctx, scope, assetIDs)
	if err != nil {
		return nil, err
	}
	if !scope.Restricted() {
		return func(a shared.ID, _ *shared.ID) bool { return inScope(a) }, nil
	}
	visible, err := e.Filter(ctx, &shared.DataScope{TenantID: scope.TenantID, UserID: scope.UserID, Unrestricted: true}, assetIDs)
	if err != nil {
		return nil, err
	}
	uid := scope.UserID
	return func(a shared.ID, to *shared.ID) bool {
		return inScope(a) || (to != nil && *to == uid && (a.IsZero() || visible(a)))
	}, nil
}

// FilterForCaller is Filter for the request's caller.
func (e *Enforcer) FilterForCaller(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (func(shared.ID) bool, error) {
	scope, err := e.Resolve(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return e.Filter(ctx, scope, assetIDs)
}

func dedupe(ids []shared.ID) []shared.ID {
	seen := make(map[shared.ID]struct{}, len(ids))
	out := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok || id.IsZero() {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// MembershipReader reads a user's membership in a tenant (tenant.Repository).
type MembershipReader interface {
	GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error)
}

// MembershipAdminLookup is the AdminLookup production wires: the team role
// (GetMembership reads v_user_effective_role) is owner or admin, the way the
// access token decides it. A membership that is not ACTIVE (disabled or
// offboarded) acts as nobody: ErrInactivePrincipal makes ForUser, and every
// background job acting on the member's behalf (a scheduled scan, a report),
// refuse instead of running with a bypass the person no longer holds.
func MembershipAdminLookup(members MembershipReader) AdminLookup {
	return func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := members.GetMembership(ctx, userID, tenantID)
		if err != nil {
			return false, err
		}
		if !m.IsActive() {
			return false, ErrInactivePrincipal
		}
		return m.IsOwner() || m.IsAdmin(), nil
	}
}

// MembershipOwnerLookup is the OwnerLookup production wires: the team role
// is owner and the membership is active.
func MembershipOwnerLookup(members MembershipReader) OwnerLookup {
	return func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := members.GetMembership(ctx, userID, tenantID)
		if err != nil {
			return false, err
		}
		return m.IsActive() && m.IsOwner(), nil
	}
}

// IsAdmin reports whether userID is an administrator of the tenant, using the
// admin lookup (false without one, or for an empty user). It is for callers
// that decide about a user other than the request's caller.
func (e *Enforcer) IsAdmin(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	if e == nil || e.adminLookup == nil || userID.IsZero() {
		return false, nil
	}
	c, err := e.storedCaller(ctx, tenantID, userID)
	return c.IsAdmin, err
}
