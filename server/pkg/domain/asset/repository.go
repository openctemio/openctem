package asset

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// LifecycleRepository is a narrow side-interface for RFC-004 Phase 0
// operations that bypass the full Asset reconstruction path. Kept
// separate from the main Repository so mock implementations in tests
// do not have to add a method they don't use — mocks can embed a
// no-op if they need to satisfy AssetService's constructor.
//
// The Postgres AssetRepository implements both interfaces; the
// lifecycle worker and snooze endpoints accept LifecycleRepository
// explicitly so only the call sites that need these operations pay
// the coupling cost.
type LifecycleRepository interface {
	// SnoozeLifecycle updates lifecycle_paused_until without
	// round-tripping through Asset reconstruction. pausedUntil=nil
	// clears the snooze. When reactivate is true AND the current
	// status is stale/inactive, status also flips to active in the
	// same UPDATE — manual snooze expresses operator intent to
	// treat the asset as alive.
	SnoozeLifecycle(ctx context.Context, tenantID, assetID shared.ID, pausedUntil *time.Time, reactivate bool) error
	// PauseReactivated pauses the worker until then on those of the tenant's
	// assets that are not active now. It runs before a person's change to
	// active and never shortens a pause.
	PauseReactivated(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, until time.Time) error
}

// DisplayInfo is the minimal projection of an asset used to label other
// resources (e.g. the asset column of a findings list) without loading the
// full aggregate and its per-asset finding counts.
type DisplayInfo struct {
	ID   shared.ID
	Name string
	Type AssetType
	// CrownJewel and InternetFacing are the two asset facts a findings row
	// shows beside the asset name.
	CrownJewel     bool
	InternetFacing bool
	// OutOfScopeKind is why the asset is out of scope (a
	// scope.OutOfScopeKind, hiding or not); empty while it is in scope.
	OutOfScopeKind string
	// OutOfScope: that reason hides the asset from default lists and figures.
	OutOfScope bool
}

// Repository defines the interface for asset persistence.
// Alias: Store (preferred for new code)
// Security: All methods that access tenant-scoped data require tenantID parameter.
type Repository interface {
	// Create persists a new asset.
	Create(ctx context.Context, asset *Asset) error

	// GetByID retrieves an asset by its ID within a tenant.
	// Security: Requires tenantID to prevent cross-tenant data access.
	GetByID(ctx context.Context, tenantID, id shared.ID) (*Asset, error)

	// GetDisplayInfoByIDs returns the display fields (name, type) of the
	// given assets in ONE query, keyed by asset id. Ids that do not exist in
	// the tenant are simply absent from the map.
	// Security: Requires tenantID; assets of other tenants are never returned.
	GetDisplayInfoByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]DisplayInfo, error)

	// Update updates an existing asset.
	// Security: Asset's TenantID is validated internally.
	Update(ctx context.Context, asset *Asset) error

	// Delete soft-deletes an asset of the tenant (owner decision O3): it sets
	// deleted_at / deleted_by, frees its name, and detaches it from groups,
	// owners, access, relationships and identity, in one transaction. It
	// refuses an asset that has any finding with *HasFindingsError (archive it
	// instead). An already deleted or unknown asset is not found. A deleted
	// asset is excluded from every read and purged by PurgeDeleted.
	// Security: Requires tenantID to prevent cross-tenant deletion.
	Delete(ctx context.Context, tenantID, id shared.ID, deletedBy *shared.ID) error

	// PurgeDeleted hard-deletes up to limit assets soft-deleted before the
	// cutoff that still have no findings (all tenants; platform retention).
	// Returns how many were purged.
	PurgeDeleted(ctx context.Context, before time.Time, limit int) (int, error)

	// List retrieves assets with filtering, sorting, and pagination.
	List(ctx context.Context, filter Filter, opts ListOptions, page pagination.Pagination) (pagination.Result[*Asset], error)

	// Count returns the total number of assets matching the filter.
	Count(ctx context.Context, filter Filter) (int64, error)

	// ExistsByName checks if an asset with the given name exists within a tenant.
	// Security: Requires tenantID to prevent cross-tenant enumeration.
	ExistsByName(ctx context.Context, tenantID shared.ID, name string) (bool, error)

	// GetByExternalID retrieves an asset by external ID and provider.
	GetByExternalID(ctx context.Context, tenantID shared.ID, provider Provider, externalID string) (*Asset, error)

	// GetByName retrieves an asset by name within a tenant.
	GetByName(ctx context.Context, tenantID shared.ID, name string) (*Asset, error)

	// FindRepositoryByRepoName finds a repository asset whose name ends with the given repo name.
	// This is useful for matching sensor-created assets (e.g., "github.com-org/repo") with SCM imports (e.g., "repo").
	FindRepositoryByRepoName(ctx context.Context, tenantID shared.ID, repoName string) (*Asset, error)

	// FindRepositoryByFullName finds a repository asset that matches the given full name (org/repo format).
	// It searches for assets whose name or external_id contains the full name pattern.
	FindRepositoryByFullName(ctx context.Context, tenantID shared.ID, fullName string) (*Asset, error)

	// FindByIP finds an existing asset by IP address.
	// Searches: name, properties->>'ip', properties->'ip_address'->>'address'.
	// Returns nil, nil if not found.
	FindByIP(ctx context.Context, tenantID shared.ID, ip string) (*Asset, error)

	// FindByHostname finds an existing asset by hostname.
	// Searches: name, properties->>'hostname'.
	// Returns nil, nil if not found.
	FindByHostname(ctx context.Context, tenantID shared.ID, hostname string) (*Asset, error)

	// ==========================================================================
	// Batch Operations (for high-performance ingestion)
	// ==========================================================================

	// GetByNames retrieves multiple assets by their names within a tenant.
	// Returns a map of name -> Asset for found assets.
	GetByNames(ctx context.Context, tenantID shared.ID, names []string) (map[string]*Asset, error)

	// UpsertBatch creates or updates multiple assets in a single operation.
	// Uses PostgreSQL ON CONFLICT for atomic upsert behavior.
	// Returns the number of created and updated assets, and persistedIDs: a
	// map of asset name -> the AUTHORITATIVE id the row actually holds after the
	// upsert. ON CONFLICT (tenant_id, name) keeps the pre-existing row's id, so a
	// locally-generated id can lose a concurrent create race and never be
	// persisted; callers MUST reconcile any id they hold against persistedIDs
	// before linking child rows (e.g. findings) to it.
	//
	// When the organization's asset limit refuses some of the new assets, the
	// rest is stored and returned together with an *OverLimitError naming them.
	UpsertBatch(ctx context.Context, assets []*Asset) (created int, updated int, persistedIDs map[string]shared.ID, err error)

	// ListDistinctTags returns the tags of the assets of a tenant that
	// access admits (data scope; never an asset hidden from the caller),
	// most used first, and, when asked, the system tags the caller may see.
	ListDistinctTags(ctx context.Context, tenantID shared.ID, access AccessScope, q TagListQuery) (TagList, error)

	// GetAssetTypeBreakdown returns total and exposed counts grouped by asset_type in a single query,
	// over the assets in scope (nil scope: the whole tenant).
	// This replaces the N+1 pattern of calling Count() per type.
	GetAssetTypeBreakdown(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, af *attribution.StateFilter) (map[string]AssetTypeStats, error)

	// GetAverageRiskScore returns the average risk_score of the assets in scope (nil scope: the whole tenant).
	// This replaces loading all assets into memory to compute the average.
	GetAverageRiskScore(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, af *attribution.StateFilter) (float64, error)

	// BatchUpdateRiskScores updates risk scores for multiple assets in a single query.
	// Uses PostgreSQL unnest() for efficient bulk updates.
	BatchUpdateRiskScores(ctx context.Context, tenantID shared.ID, assets []*Asset) error

	// BulkUpdateStatus sets the status of assets and writes one state history
	// entry for each asset whose status changes, together or not at all. It
	// returns how many of the assets exist.
	BulkUpdateStatus(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, status Status, by StatusChangeRecord) (int64, error)

	// GetAggregateStats computes all asset statistics using SQL aggregation.
	// Filters: types (asset_type ANY), tags (overlap, matches List semantics).
	// access applies the acting user's data scope, the same predicate as List.
	// attributionValues are the list's ?attribution= values, applied through
	// the list's own field, so a count matches the list it opens (none = every
	// attribution state).
	GetAggregateStats(ctx context.Context, tenantID shared.ID, access AccessScope, types, lenses, tags []string, subType string, attributionValues []string, outOfScope string, countByFields ...string) (*AggregateStats, error)

	// GetInventoryOverview counts the caller's assets per (lens, type,
	// sub-type) for the inventory overview, in one aggregate query.
	// access applies the acting user's data scope, the same predicate as List.
	GetInventoryOverview(ctx context.Context, tenantID shared.ID, access AccessScope) ([]InventoryOverviewRow, error)

	// GetPropertyFacets returns distinct JSONB property keys and their top values for faceted filtering.
	// access applies the acting user's data scope, the same predicate as List.
	GetPropertyFacets(ctx context.Context, tenantID shared.ID, access AccessScope, types []string, subType string) ([]PropertyFacet, error)

	// ListAllNodes fetches every asset for the tenant as lightweight graph nodes.
	// Used exclusively by attack path scoring which needs the full set of assets
	// in-memory. Columns are minimal (id, name, type, exposure, criticality,
	// risk_score, is_crown_jewel, finding_count) to keep the query fast.
	ListAllNodes(ctx context.Context, tenantID shared.ID) ([]AssetNode, error)

	// SetCrownJewel sets the crown-jewel flag and business impact of an
	// asset of the tenant (shared.ErrNotFound when there is none). It is the
	// only writer of the flag.
	SetCrownJewel(ctx context.Context, tenantID, assetID shared.ID, isCrownJewel bool, impactScore float64, impactNotes string) error
}

// AssetNode is a lightweight representation of an asset used for in-memory
// graph traversal (attack path scoring). It carries only the fields needed
// to build adjacency lists and compute path risk scores.
type AssetNode struct {
	ID           string
	Name         string
	AssetType    string
	SubType      string
	Exposure     string
	Criticality  string
	RiskScore    int
	IsCrownJewel bool
	// FindingCount is every open finding of the asset; SharedFindingCount
	// leaves out pentest findings (for members of their campaign only).
	FindingCount       int
	SharedFindingCount int
}

// PropertyFacet represents a property key with its distinct values for filtering UI.
type PropertyFacet struct {
	Key    string
	Label  string
	Values []string
	Count  int
}

// InventoryOverviewRow is one (lens, type, sub-type) of the inventory
// overview. Total and the attention counts cover the assets the default
// inventory lists (attribution confirmed, dependency or monitor only, or no
// record); NeedsReview counts the names in the review queue (needs_review,
// candidate), which the default inventory hides. Rejected names are in
// neither.
type InventoryOverviewRow struct {
	Lens        string `json:"lens"`
	Type        string `json:"type"`
	SubType     string `json:"sub_type"`
	Total       int    `json:"total"`
	Unowned     int    `json:"unowned"`
	HighRisk    int    `json:"high_risk"`
	New7d       int    `json:"new_7d"`
	NeedsReview int    `json:"needs_review"`
}

// AggregateStats holds all statistics computed via SQL aggregation.
type AggregateStats struct {
	Total     int
	ByType    map[string]int
	BySubType map[string]int
	// ByTypeSubType counts by stored type and sub-type, keyed "type" or
	// "type/sub_type": enough to place every row in its registry class.
	ByTypeSubType map[string]int
	ByStatus      map[string]int
	ByCriticality map[string]int
	// CrownJewelsByCriticality counts the crown jewels under their own
	// criticality. A crown jewel counts as critical whatever that rating is.
	CrownJewelsByCriticality map[string]int
	ByScope                  map[string]int
	ByExposure               map[string]int
	WithFindings             int
	// WorkCount and InformationalCount are the two parts of the open figure.
	WorkCount          int
	InformationalCount int
	FindingsTotal      int
	HighRiskCount      int
	RiskScoreAvg       float64
	// MetadataCounts: JSONB property value counts. Key=field, Value=map[value]count.
	MetadataCounts map[string]map[string]int
	// CTEM inventory facet counts. Boolean facets use keys "true"/"false";
	// business unit keys are BU ids; classification/environment/provider use
	// the stored value (or "unset" when NULL).
	ByDataClassification map[string]int
	ByEnvironment        map[string]int
	ByProvider           map[string]int
	ByInternetFacing     map[string]int
	ByHasOwner           map[string]int
	ByControlPlane       map[string]int
	ByBusinessUnit       map[string]int
}

// AssetTypeStats holds per-type aggregate counts.
type AssetTypeStats struct {
	Total   int
	Exposed int
}

// RepositoryExtensionRepository defines the interface for repository extension persistence.
type RepositoryExtensionRepository interface {
	// Create persists a new repository extension.
	Create(ctx context.Context, repo *RepositoryExtension) error

	// GetByAssetID retrieves a repository extension by asset ID.
	GetByAssetID(ctx context.Context, assetID shared.ID) (*RepositoryExtension, error)

	// Update updates an existing repository extension.
	Update(ctx context.Context, repo *RepositoryExtension) error

	// Delete removes a repository extension by asset ID.
	Delete(ctx context.Context, assetID shared.ID) error

	// GetByFullName retrieves a repository by full name.
	GetByFullName(ctx context.Context, tenantID shared.ID, fullName string) (*RepositoryExtension, error)

	// ListByTenant retrieves all repositories for a tenant.
	ListByTenant(ctx context.Context, tenantID shared.ID, opts ListOptions, page pagination.Pagination) (pagination.Result[*RepositoryExtension], error)

	// GetByAssetIDs retrieves repository extensions for multiple asset IDs in a single query.
	// Returns a map keyed by asset ID. Missing entries indicate no extension exists for that asset.
	GetByAssetIDs(ctx context.Context, assetIDs []shared.ID) (map[shared.ID]*RepositoryExtension, error)

	// KnownFacts reads what is known about the tenant's repositories, without
	// the values the platform fills in when nobody said them.
	KnownFacts(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID]RepositoryFacts, error)
}

// RepositoryFacts is what is known about a repository: each value came from
// the code host, a signed token, a scan or a person. Empty means not known.
type RepositoryFacts struct {
	DefaultBranch string
	// HostDefaultBranch is the default branch the code host names; a person
	// may have chosen another one.
	HostDefaultBranch string
	Visibility        string
	LastScannedAt     *time.Time
}

// DomainName is one domain condition of a Filter.
type DomainName struct {
	Name       string
	Subdomains bool
}

// Filter defines the filtering options for listing assets.
type Filter struct {
	TenantID      *string       // Filter by tenant ID
	Name          *string       // Filter by name (partial match)
	Types         []AssetType   // Filter by asset types
	Lenses        []Lens        // Filter by registry lens (the stored asset_lens)
	Criticalities []Criticality // Filter by criticality levels
	Statuses      []Status      // Filter by statuses
	InScope       bool          // Leave out hidden assets (out_of_scope_hides)
	Scopes        []Scope       // Filter by scopes
	Exposures     []Exposure    // Filter by exposure levels
	Providers     []Provider    // Filter by providers
	SyncStatuses  []SyncStatus  // Filter by sync statuses
	Tags          []string      // Filter by tags (any of them, or all with TagsMatchAll)
	TagsMatchAll  bool          // Tags: the asset must carry every tag
	ExcludeTags   []string      // Leave out assets carrying any of these tags
	Search        *string       // Full-text search across name and description
	MinRiskScore  *int          // Filter by minimum risk score
	MaxRiskScore  *int          // Filter by maximum risk score
	HasFindings   *bool         // Filter by whether asset has findings
	// Freshness keeps assets whose data is "stale" (an attribute class past
	// its TTL) or "never" (a passive class that applies was never observed);
	// docs/architecture/asset-freshness.md. "" = no filter.
	Freshness string
	// Resolution keeps host-name assets by whether their name resolves
	// ("not_resolving": the platform knows it does not; "resolving": it
	// does). A name never checked matches neither. "" = no filter.
	Resolution string
	// Coverage keeps assets the coverage ledger tracks that had a
	// successful run of any capability within CoverageWindow ("covered"),
	// or none ("uncovered"). "" = no filter.
	Coverage string
	// CoverageCause keeps the uncovered assets whose coverage gap has this
	// cause (no_sensor, platform_failure, paused, target_unreachable,
	// never_run, overdue, out_of_scope, other); it implies "uncovered".
	// Unknown values are ignored. "" = no filter.
	CoverageCause string
	// Technologies keeps assets using any of these technologies (normalised
	// names, RFC-112); TechnologyCategories keeps assets with a technology
	// in any of these categories.
	Technologies         []string
	TechnologyCategories []string
	// TechnologyVersion, when set, keeps assets whose matching technology
	// (one of Technologies, or any) has exactly this version; "" is a
	// version the tools could not tell.
	TechnologyVersion *string
	ParentID          *string             // Filter by parent asset ID
	IsCrownJewel      *bool               // Filter crown jewel assets
	SubType           *string             // Filter by sub_type
	PropertiesFilter  map[string][]string // Filter by JSONB properties (AND across keys, OR within values)

	// CTEM inventory dimensions (all optional; back-compat when unset).
	BusinessUnitIDs []string // Filter by business_units membership (business_unit_assets)
	// AssetGroupIDs keeps the members of any of these asset groups of the
	// tenant (asset_group_members).
	AssetGroupIDs []string
	// OwnerIDs keeps the assets owned by any of these users or groups of
	// the tenant (asset_owners).
	OwnerIDs     []string
	IDs          []string // Only these assets (a batch lookup by id; data scope still applies)
	UnderDomains []string // Names equal to or below these DNS names (example.com, *.example.com)
	InCIDRs      []string // Address assets (ip_address, host named by an address) inside these ranges
	// DomainNames keeps the names that are one of these domains, or (with
	// Subdomains) below one on a label boundary. Names are normalised
	// (lowercase, punycode) by the caller.
	DomainNames         []DomainName
	HasOwner            *bool      // Filter assets with/without an assigned owner (asset_owners)
	DataClassifications []string   // Filter by data_classification (public|internal|confidential|restricted|secret)
	IsControlPlane      *bool      // Filter assets that are a control-plane dependency (asset_relationships edge)
	InternetFacing      *bool      // Filter by internet-facing (InternetFacingSQL)
	Environments        []string   // Filter by environment (production|staging|development|testing|dr)
	LastSeenAfter       *time.Time // Filter assets last seen at/after this time (freshness)
	LastSeenBefore      *time.Time // Filter assets last seen at/before this time (freshness)
	// ExpiresAfter / ExpiresBefore keep the assets whose expiry property
	// (format expiry: not_after, expires_at) is after / before this time.
	// An asset without a readable expiry never matches either.
	ExpiresAfter  *time.Time
	ExpiresBefore *time.Time
	CreatedAfter  *time.Time // Filter assets added to the inventory at/after this time
	CreatedBefore *time.Time // Filter assets added to the inventory at/before this time
	// ExposureChangedOrCreatedAfter keeps assets that were added, or whose
	// exposure level last changed, at/after this time. Combined with an
	// Exposures filter it answers "newly exposed since t".
	ExposureChangedOrCreatedAfter *time.Time

	// Attribution filters by the asset's attribution (RFC-036 §6.4): the
	// stored states to match, and whether an asset with no record (legacy,
	// counted as confirmed) matches too. Nil = no attribution filter.
	Attribution *attribution.StateFilter

	// CoveredByScopeTarget keeps the assets the scope join confirmed through
	// this scope entry (matches_scope_target evidence from it).
	CoveredByScopeTarget *shared.ID

	// Triage filters (research/124, RFC-054 §15). ScopeStatuses keeps the
	// assets whose scope status is one of in_scope, not_covered, excluded or
	// internal (computed from the tenant's entries and exclusions).
	// DiscoveredBy keeps assets with evidence of one of these attribution
	// rules, DiscoveryTechniques with evidence from one of these techniques
	// (cert_transparency, a scanner name, ...). Min/MaxConfidence bound the
	// recorded attribution confidence (assets without a record count as
	// 100, as the attribution API reports them).
	ScopeStatuses []string
	// MonitoringStates keeps the assets whose derived monitoring state
	// (MonitoringStateOf) is one of these; UnclassifiedScanned is the
	// tenant's input to it (its unclassified-scans mode is not off).
	MonitoringStates []string
	// LivenessStates: the asset's liveness state (asset_liveness; unknown
	// when it has no row).
	LivenessStates      []string
	UnclassifiedScanned bool
	// Primary keeps the organization's root domains only (PrimarySQL).
	Primary             bool
	DiscoveredBy        []string
	DiscoveryTechniques []string
	MinConfidence       *int
	MaxConfidence       *int

	// ProgramAssets: "only" keeps the assets a bug-bounty program lists or
	// covers (system tag bug-bounty); "exclude" leaves out the program-only
	// ones (RFC-065 §16.5). Empty: no filter.
	ProgramAssets string
	// ProgramTagViewer: when set, the tag filter and ProgramAssets "only"
	// match only the system tags derived from programs not hidden from this
	// user (RFC-065 §15.3), so a non-member cannot learn through the filter
	// that a private program covers a shared asset. Nil (owners, internal
	// calls) matches every stored system tag.
	ProgramTagViewer *shared.ID

	// Layer 2: Data Scope. When set, only the assets in this user's scope
	// rows (user_accessible_assets) are returned; a user with none sees none.
	DataScopeUserID *shared.ID
	// DataScopeUnrestricted: DataScopeUserID sees every asset except the
	// ones hidden from them (private program assets, RFC-065 §15.3).
	DataScopeUnrestricted bool
}

// ListOptions contains options for listing assets (sorting).
type ListOptions struct {
	Sort *pagination.SortOption
}

// NewListOptions creates empty list options.
func NewListOptions() ListOptions {
	return ListOptions{}
}

// WithSort adds sorting options.
func (o ListOptions) WithSort(sort *pagination.SortOption) ListOptions {
	o.Sort = sort
	return o
}

// CriticalityRankSQL orders criticality by level (critical highest), not by
// spelling: the column is text, so a plain ORDER BY put "low" above
// "medium". Unknown values rank with none.
const CriticalityRankSQL = "CASE criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3 " +
	"WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"

// ExposureRankSQL orders exposure by reach (public highest), not by spelling.
const ExposureRankSQL = "CASE exposure WHEN 'public' THEN 4 WHEN 'restricted' THEN 3 " +
	"WHEN 'private' THEN 2 WHEN 'isolated' THEN 1 ELSE 0 END"

// AllowedSortFields returns the allowed sort fields for assets. Values are
// trusted SQL expressions; the client only picks a key.
func AllowedSortFields() map[string]string {
	return map[string]string{
		"name":          "name",
		"created_at":    "created_at",
		"updated_at":    "updated_at",
		"criticality":   CriticalityRankSQL,
		"status":        "status",
		"type":          "asset_type",
		"scope":         "scope",
		"exposure":      ExposureRankSQL,
		"risk_score":    "risk_score",
		"finding_count": "finding_count",
		"first_seen":    "first_seen",
		"last_seen":     "last_seen",
		"provider":      "provider",
		"sync_status":   "sync_status",
		"last_synced":   "last_synced_at",
	}
}

// NewFilter creates an empty filter.
func NewFilter() Filter {
	return Filter{}
}

// WithName adds a name filter.
func (f Filter) WithName(name string) Filter {
	f.Name = &name
	return f
}

// WithTypes adds a types filter.
func (f Filter) WithTypes(types ...AssetType) Filter {
	f.Types = types
	return f
}

// WithCriticalities adds a criticalities filter.
func (f Filter) WithCriticalities(criticalities ...Criticality) Filter {
	f.Criticalities = criticalities
	return f
}

// WithStatuses adds a statuses filter.
func (f Filter) WithStatuses(statuses ...Status) Filter {
	f.Statuses = statuses
	return f
}

// TagListQuery narrows the tag list (GET /assets/tags).
type TagListQuery struct {
	// Prefix keeps the tags starting with it; Search the tags containing it
	// (both case-insensitive).
	Prefix string
	Search string
	// Types keeps the tags of assets of these types.
	Types []string
	// Limit caps each list (tags, system tags).
	Limit int
	// IncludeSystem also lists the system tags (derived from program links).
	IncludeSystem bool
	// ProgramTagViewer: when set, only the system tags of programs not hidden
	// from this user are listed (same rule as Filter.ProgramTagViewer).
	ProgramTagViewer *shared.ID
}

// TagList is the tags of a tenant's assets, most used first.
type TagList struct {
	Tags       []string
	SystemTags []string
}

// WithTags adds a tags filter.
func (f Filter) WithTags(tags ...string) Filter {
	f.Tags = tags
	return f
}

// WithSearch adds a full-text search filter.
func (f Filter) WithSearch(search string) Filter {
	f.Search = &search
	return f
}

// WithTenantID adds a tenant ID filter.
func (f Filter) WithTenantID(tenantID string) Filter {
	f.TenantID = &tenantID
	return f
}

// WithLenses adds a lens filter.
func (f Filter) WithLenses(lenses ...Lens) Filter {
	f.Lenses = lenses
	return f
}

// WithScopes adds a scopes filter.
func (f Filter) WithScopes(scopes ...Scope) Filter {
	f.Scopes = scopes
	return f
}

// WithExposures adds an exposures filter.
func (f Filter) WithExposures(exposures ...Exposure) Filter {
	f.Exposures = exposures
	return f
}

// WithMinRiskScore adds a minimum risk score filter.
func (f Filter) WithMinRiskScore(score int) Filter {
	f.MinRiskScore = &score
	return f
}

// CoverageWindow is how recent a successful run must be for an asset to
// count as covered (the asset list's coverage filter and the dashboard's
// Discovery stage).
const CoverageWindow = 30 * 24 * time.Hour

// CoverageValues are the values of the coverage filter.
var CoverageValues = []string{"covered", "uncovered"}

// WithMaxRiskScore adds a maximum risk score filter.
func (f Filter) WithMaxRiskScore(score int) Filter {
	f.MaxRiskScore = &score
	return f
}

// WithHasFindings adds a has findings filter.
func (f Filter) WithHasFindings(hasFindings bool) Filter {
	f.HasFindings = &hasFindings
	return f
}

// WithProviders adds a providers filter.
func (f Filter) WithProviders(providers ...Provider) Filter {
	f.Providers = providers
	return f
}

// WithSyncStatuses adds a sync statuses filter.
func (f Filter) WithSyncStatuses(statuses ...SyncStatus) Filter {
	f.SyncStatuses = statuses
	return f
}

// WithParentID adds a parent ID filter.
func (f Filter) WithParentID(parentID string) Filter {
	f.ParentID = &parentID
	return f
}

// AccessScope narrows an aggregate read (stats, property facets) to the
// assets the acting user may list. It carries the same field the list's
// Filter uses, so the repository applies the very same data-scope predicate
// to counts as to rows. The zero value applies no data scope (admin, or a
// caller with no user such as an API key), exactly like an unset Filter.
type AccessScope struct {
	DataScopeUserID *shared.ID
	// DataScopeUnrestricted: DataScopeUserID sees every asset except the
	// ones hidden from them (private program assets, RFC-065 §15.3).
	DataScopeUnrestricted bool
}

// AccessScope returns the data-scope part of the filter.
func (f Filter) AccessScope() AccessScope {
	return AccessScope{DataScopeUserID: f.DataScopeUserID, DataScopeUnrestricted: f.DataScopeUnrestricted}
}

// WithDataScopeUserID adds a data scope filter by user's group membership.
func (f Filter) WithDataScopeUserID(id shared.ID) Filter {
	f.DataScopeUserID = &id
	return f
}

// WithDataScope narrows to a resolved data scope (nil = unchanged).
func (f Filter) WithDataScope(scope *shared.DataScope) Filter {
	if scope != nil {
		id := scope.UserID
		f.DataScopeUserID = &id
		f.DataScopeUnrestricted = scope.Unrestricted
	}
	return f
}

// WithPropertiesFilter adds JSONB properties key=values filter pairs.
func (f Filter) WithPropertiesFilter(kv map[string][]string) Filter {
	f.PropertiesFilter = kv
	return f
}

// WithUnderDomains keeps the assets named after one of these DNS names or a
// name below it.
func (f Filter) WithUnderDomains(names ...string) Filter {
	f.UnderDomains = names
	return f
}

// WithInCIDRs keeps the address assets inside one of these ranges.
func (f Filter) WithInCIDRs(cidrs ...string) Filter {
	f.InCIDRs = cidrs
	return f
}

// WithIDs narrows the list to these asset ids (a batch lookup).
func (f Filter) WithIDs(ids ...string) Filter {
	f.IDs = ids
	return f
}

// WithAssetGroupIDs keeps the members of these asset groups.
func (f Filter) WithAssetGroupIDs(ids ...string) Filter {
	f.AssetGroupIDs = ids
	return f
}

// WithOwnerIDs keeps the assets owned by these users or groups.
func (f Filter) WithOwnerIDs(ids ...string) Filter {
	f.OwnerIDs = ids
	return f
}

// WithBusinessUnitIDs filters by business_units membership.
func (f Filter) WithBusinessUnitIDs(ids ...string) Filter {
	f.BusinessUnitIDs = ids
	return f
}

// WithAttribution filters by attribution state (RFC-036).
func (f Filter) WithAttribution(af attribution.StateFilter) Filter {
	f.Attribution = &af
	return f
}

// WithHasOwner filters assets with (true) or without (false) an assigned owner.
func (f Filter) WithHasOwner(hasOwner bool) Filter {
	f.HasOwner = &hasOwner
	return f
}

// WithDataClassifications filters by data classification level.
func (f Filter) WithDataClassifications(classifications ...string) Filter {
	f.DataClassifications = classifications
	return f
}

// WithIsControlPlane filters assets that are (true) or are not (false) a control-plane dependency.
func (f Filter) WithIsControlPlane(isControlPlane bool) Filter {
	f.IsControlPlane = &isControlPlane
	return f
}

// WithInScope leaves out assets that are not ours, retired or archived, as every figure and
// overview does (docs/architecture/out-of-scope.md).
func (f Filter) WithInScope() Filter {
	f.InScope = true
	return f
}

// WithInternetFacing filters by internet-facing (InternetFacingSQL).
func (f Filter) WithInternetFacing(v bool) Filter {
	f.InternetFacing = &v
	return f
}

// WithEnvironments filters by environment.
func (f Filter) WithEnvironments(environments ...string) Filter {
	f.Environments = environments
	return f
}

// WithLastSeenAfter filters assets last seen at/after t.
func (f Filter) WithLastSeenAfter(t time.Time) Filter {
	f.LastSeenAfter = &t
	return f
}

// WithCreatedAfter filters assets added to the inventory at/after t.
func (f Filter) WithCreatedAfter(t time.Time) Filter {
	f.CreatedAfter = &t
	return f
}

// WithExposureChangedOrCreatedAfter filters assets added, or whose exposure
// last changed, at/after t.
func (f Filter) WithExposureChangedOrCreatedAfter(t time.Time) Filter {
	f.ExposureChangedOrCreatedAfter = &t
	return f
}

// WithLastSeenBefore filters assets last seen at/before t.
func (f Filter) WithLastSeenBefore(t time.Time) Filter {
	f.LastSeenBefore = &t
	return f
}

// IsEmpty returns true if no filters are set.
func (f Filter) IsEmpty() bool {
	return f.TenantID == nil &&
		f.Name == nil &&
		len(f.Types) == 0 &&
		len(f.Lenses) == 0 &&
		len(f.Criticalities) == 0 &&
		len(f.Statuses) == 0 &&
		len(f.Scopes) == 0 &&
		len(f.Exposures) == 0 &&
		len(f.Providers) == 0 &&
		len(f.SyncStatuses) == 0 &&
		len(f.Tags) == 0 &&
		f.Search == nil &&
		f.MinRiskScore == nil &&
		f.MaxRiskScore == nil &&
		f.HasFindings == nil &&
		f.Freshness == "" &&
		f.Resolution == "" &&
		f.Coverage == "" &&
		len(f.Technologies) == 0 &&
		len(f.TechnologyCategories) == 0 &&
		f.TechnologyVersion == nil &&
		f.ParentID == nil &&
		f.DataScopeUserID == nil &&
		len(f.PropertiesFilter) == 0 &&
		len(f.BusinessUnitIDs) == 0 &&
		len(f.AssetGroupIDs) == 0 &&
		len(f.OwnerIDs) == 0 &&
		len(f.IDs) == 0 &&
		len(f.UnderDomains) == 0 &&
		len(f.InCIDRs) == 0 &&
		f.HasOwner == nil &&
		len(f.DataClassifications) == 0 &&
		f.IsControlPlane == nil &&
		f.InternetFacing == nil &&
		len(f.Environments) == 0 &&
		f.LastSeenAfter == nil &&
		f.LastSeenBefore == nil &&
		f.ExpiresAfter == nil &&
		f.ExpiresBefore == nil &&
		f.CreatedAfter == nil &&
		f.CreatedBefore == nil &&
		f.ExposureChangedOrCreatedAfter == nil
}
