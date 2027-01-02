package finding

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Findings listed through the list query contract
// (docs/rfcs/RFC-048-list-query-contract.md): the handler decodes the
// request into a filterspec.Spec, and this service compiles it as the caller,
// so the tenant, the caller's data scope and the pentest membership rule are
// always part of the query.

// FilterCaller is the request's caller for a filtered read.
type FilterCaller struct {
	TenantID string
	UserID   string
	IsAdmin  bool
	// APIKey marks a request authenticated with an API key: a key never
	// inherits its holder's full-data role (datascope.Caller.APIKey).
	APIKey bool
	// Has reports the caller's permissions (for permission-gated fields).
	Has func(permission string) bool
	// PentestAIAllowTLP, when non-nil, leaves out the pentest findings of
	// campaigns kept away from AI applications (a TLP outside these levels,
	// or AI assistants turned off for the campaign). The MCP tools set it.
	PentestAIAllowTLP []string
	// Fields, when set, is what the caller may filter, search and sort by
	// instead of vulnerability.FindingFields. The MCP tools set it.
	Fields *filterspec.Registry
}

// compileFor compiles a findings spec as the caller's actor, with the
// branch default, the fields the caller may use and its AI TLP limit.
func compileFor(c FilterCaller, spec *filterspec.Spec, actor filterspec.Actor) (*filterspec.Where, error) {
	fields := vulnerability.FindingFields
	if c.Fields != nil {
		fields = c.Fields
	}
	where, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), fields, actor)
	if err != nil {
		return nil, err
	}
	return withAITLP(where, c.PentestAIAllowTLP), nil
}

// withAITLP ANDs the AI TLP limit to a compiled findings WHERE (nil tlps:
// unchanged). A compiled WHERE is a top-level AND chain whose first term is
// the tenant predicate, so the limit is one more term at its end.
func withAITLP(w *filterspec.Where, tlps []string) *filterspec.Where {
	if tlps == nil {
		return w
	}
	out := *w
	out.Args = append(append([]any{}, w.Args...), pq.StringArray(tlps))
	out.SQL = w.SQL + " AND " + vulnerability.PentestAITLPSQL("$"+strconv.Itoa(w.NextArg))
	out.NextArg = w.NextArg + 1
	return &out
}

// findingWhereRepo is the part of the finding repository that runs compiled
// filters. postgres.FindingRepository implements it.
type findingWhereRepo interface {
	ListWhere(ctx context.Context, w *filterspec.Where, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error)
	ListWhereCapped(ctx context.Context, w *filterspec.Where, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], bool, error)
	CountWhere(ctx context.Context, w *filterspec.Where) (int64, error)
	GetStatsWhere(ctx context.Context, w *filterspec.Where) (*vulnerability.FindingStats, error)
}

var errNoFindingWhereRepo = errors.New("finding repository cannot run compiled filters")

// FilterActor resolves the caller's data scope and returns the actor every
// findings filter compiles as.
func (s *VulnerabilityService) FilterActor(ctx context.Context, c FilterCaller) (filterspec.Actor, error) {
	return filterActor(ctx, s.dataScope, c)
}

// filterActor resolves c's data scope with e. It fails closed: a member's
// read with no enforcer wired, or a failed scope lookup, is an error.
func filterActor(ctx context.Context, e *datascope.Enforcer, c FilterCaller) (filterspec.Actor, error) {
	actor, _, err := filterActorKind(ctx, e, c)
	return actor, err
}

// filterActorKind is filterActor, and says whether the caller has all data of
// the organization: not when a private program is hidden from them, and not
// when the scope is missing or was not decided.
func filterActorKind(ctx context.Context, e *datascope.Enforcer, c FilterCaller) (_ filterspec.Actor, allData bool, _ error) {
	tenantID, err := shared.IDFromString(c.TenantID)
	if err != nil {
		return filterspec.Actor{}, false, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	var userID shared.ID
	if c.UserID != "" {
		if userID, err = shared.IDFromString(c.UserID); err != nil {
			return filterspec.Actor{}, false, fmt.Errorf("%w: invalid acting user", shared.ErrValidation)
		}
	}
	var scope *shared.DataScope
	kind := datascope.ResolutionNone
	switch {
	case c.UserID == "":
		// Every caller of this path is a request. A caller with no user is
		// not trusted as internal work: it compiles with an empty scope and
		// reads no scoped rows (fail closed). Background work uses
		// filterspec.SystemActor instead.
		scope = &shared.DataScope{TenantID: tenantID}
	case !c.IsAdmin:
		if e == nil {
			return filterspec.Actor{}, false, errors.New("data scope enforcer not configured")
		}
		// An API key never inherits its holder's full-data role.
		scope, kind, err = e.ResolveForKind(ctx, tenantID, datascope.Caller{UserID: c.UserID, IsAdmin: false, APIKey: c.APIKey})
	case e != nil:
		// An administrator is not narrowed to scope rows, but private
		// program assets stay hidden unless they are an owner or a member
		// (RFC-065 §15.3).
		scope, kind, err = e.ResolveForKind(ctx, tenantID, datascope.Caller{UserID: c.UserID, IsAdmin: true, IsOwner: e.CallerOf(ctx).IsOwner, APIKey: c.APIKey})
	}
	if err != nil {
		return filterspec.Actor{}, false, fmt.Errorf("resolve data scope: %w", err)
	}
	actor, err := filterspec.UserActor(filterspec.UserActorInput{
		TenantID: tenantID, UserID: userID, IsAdmin: c.IsAdmin, Scope: scope, Has: c.Has,
	})
	return actor, kind == datascope.ResolutionUnrestricted, err
}

// ListFindingsBySpec lists findings for a decoded filter, as the caller. A
// filter that does not compile for the caller (a field they may not use)
// returns a *filterspec.Error. Its total stops at
// vulnerability.FindingCountCap (TotalCapped), so an answer never waits for a
// count of a whole organization.
func (s *VulnerabilityService) ListFindingsBySpec(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (FindingListPage, error) {
	var empty FindingListPage
	repo, ok := s.findingRepo.(findingWhereRepo)
	if !ok {
		return empty, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return empty, err
	}
	where, err := compileFor(c, spec, actor)
	if err != nil {
		return empty, err
	}
	page := FindingListPage{}
	page.Result, page.TotalCapped, err = repo.ListWhereCapped(ctx, where, pagination.New(spec.Page, spec.PerPage))
	if err != nil {
		return empty, err
	}
	return page, nil
}

type findingReasonsRepo interface {
	CountOutOfScopeReasons(ctx context.Context, w *filterspec.Where) (map[scope.OutOfScopeKind]int64, error)
}

// CountOutOfScopeReasonsBySpec says how many of the findings a decoded filter
// selects each out-of-scope reason hides, as the caller: the WHERE of the list.
func (s *VulnerabilityService) CountOutOfScopeReasonsBySpec(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (map[scope.OutOfScopeKind]int64, error) {
	repo, ok := s.findingRepo.(findingReasonsRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	where, err := compileFor(c, spec, actor)
	if err != nil {
		return nil, err
	}
	return repo.CountOutOfScopeReasons(ctx, where)
}

type findingHeldRepo interface {
	CountHeldWhere(ctx context.Context, w *filterspec.Where) (int64, error)
}

// CountHeldBySpec says how many of the findings a decoded filter selects are
// held for a check, as the caller: the WHERE of the list.
func (s *VulnerabilityService) CountHeldBySpec(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (int64, error) {
	repo, ok := s.findingRepo.(findingHeldRepo)
	if !ok {
		return 0, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return 0, err
	}
	where, err := compileFor(c, spec, actor)
	if err != nil {
		return 0, err
	}
	return repo.CountHeldWhere(ctx, where)
}

// findingPageFactsRepo reads what a list shows of its findings beside their own
// rows, for the whole page in one statement.
type findingPageFactsRepo interface {
	ListWhereNoted(ctx context.Context, w *filterspec.Where, page pagination.Pagination, capped, marked bool) (pagination.Result[*vulnerability.Finding], bool, vulnerability.FindingListNotes, error)
	FindingPageFactsWhere(ctx context.Context, w *filterspec.Where, tenantID shared.ID, ids []shared.ID, marked bool) (map[shared.ID]vulnerability.FindingPageFacts, error)
}

// FindingListPage is one page of the findings list.
type FindingListPage struct {
	pagination.Result[*vulnerability.Finding]
	// TotalCapped: more findings match than Total says.
	TotalCapped bool
	// HeldCount is how many of all the findings the filter selects are held
	// for a check.
	HeldCount int64
}

// FindingRowFacts is what a list row says beside the finding's own fields.
type FindingRowFacts struct {
	Turn       vulnerability.FindingTurn
	Duplicates int
	People     vulnerability.FindingPeople
}

// ListFindingsWithFactsBySpec is ListFindingsBySpec plus, per listed finding,
// whose turn it is, who it names (FindingPeople) and how many findings marked as its duplicates the caller
// can read. The count is compiled with the same actor as the list (tenant, data
// scope, private programs, pentest membership), so a duplicate on an asset
// outside the caller's scope is neither shown nor counted. For a caller
// with all data it is asked for only when a finding of the page has a marked
// duplicate at all; for everybody else always, or the time of the answer would
// tell of duplicates they cannot read. One extra
// statement whatever the page size, for all facts together. With capped the
// total stops at vulnerability.FindingCountCap.
func (s *VulnerabilityService) ListFindingsWithFactsBySpec(ctx context.Context, c FilterCaller, spec *filterspec.Spec, capped bool) (FindingListPage, map[shared.ID]FindingRowFacts, error) {
	var empty FindingListPage
	repo, ok := s.findingRepo.(findingWhereRepo)
	if !ok {
		return empty, nil, errNoFindingWhereRepo
	}
	actor, allData, err := filterActorKind(ctx, s.dataScope, c)
	if err != nil {
		return empty, nil, err
	}
	where, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
	if err != nil {
		return empty, nil, err
	}
	page, result := pagination.New(spec.Page, spec.PerPage), FindingListPage{}
	facts, ok := s.findingRepo.(findingPageFactsRepo)
	marked := true
	switch {
	case ok:
		// marked goes to the next read and nowhere else, and only somebody
		// with all data is looked for. What remains: the time can tell them of
		// a duplicate in a pentest campaign they are not in.
		var notes vulnerability.FindingListNotes
		result.Result, result.TotalCapped, notes, err = facts.ListWhereNoted(ctx, where, page, capped, allData)
		result.HeldCount = notes.Held
		if allData {
			marked = notes.Marked
		}
	case capped:
		result.Result, result.TotalCapped, err = repo.ListWhereCapped(ctx, where, page)
	default:
		result.Result, err = repo.ListWhere(ctx, where, page)
	}
	if err != nil {
		return empty, nil, err
	}
	if !ok {
		return result, nil, nil
	}
	visible, err := filterspec.Compile(&filterspec.Spec{}, vulnerability.FindingFields, actor)
	if err != nil {
		return empty, nil, err
	}
	tid, err := shared.IDFromString(c.TenantID)
	if err != nil {
		return empty, nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	ids := make([]shared.ID, 0, len(result.Data))
	for _, f := range result.Data {
		ids = append(ids, f.ID())
	}
	// Without the facts there is no list, rather than one with a wrong turn.
	read, err := facts.FindingPageFactsWhere(ctx, visible, tid, ids, marked)
	if err != nil {
		return empty, nil, err
	}
	out := make(map[shared.ID]FindingRowFacts, len(result.Data))
	for _, f := range result.Data {
		x := read[f.ID()]
		out[f.ID()] = FindingRowFacts{Turn: f.Turn(x.FindingTurnSignals), Duplicates: x.Duplicates, People: x.FindingPeople}
	}
	return result, out, nil
}

// GetFindingStatsBySpec computes the findings stats for a decoded filter, as
// the caller: the same compiled WHERE as ListFindingsBySpec, so the metric
// strip and the table count the same rows.
func (s *VulnerabilityService) GetFindingStatsBySpec(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (*vulnerability.FindingStats, error) {
	repo, ok := s.findingRepo.(findingWhereRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	where, err := compileFor(c, spec, actor)
	if err != nil {
		return nil, err
	}
	return repo.GetStatsWhere(ctx, where)
}

type findingSLARepo interface {
	GetSLABreakdownWhere(ctx context.Context, w *filterspec.Where) (*vulnerability.SLABreakdown, error)
}

// GetFindingSLABreakdownBySpec splits the findings a decoded filter selects by
// SLA standing, as the caller: the same compiled WHERE as the list and stats.
func (s *VulnerabilityService) GetFindingSLABreakdownBySpec(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (*vulnerability.SLABreakdown, error) {
	repo, ok := s.findingRepo.(findingSLARepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	where, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}
	return repo.GetSLABreakdownWhere(ctx, where)
}

// groupsArgOffset is the first placeholder the grouped-view queries leave to
// the filter ($1 is their tenant).
const groupsArgOffset = 2

// ListFindingGroupsBySpec groups the findings a decoded filter selects, as
// the caller: the filter is compiled once against FindingFieldsF and is the
// whole WHERE of every dimension's query.
func (s *FindingActionsService) ListFindingGroupsBySpec(
	ctx context.Context, c FilterCaller, groupBy string, spec *filterspec.Spec, page pagination.Pagination,
) (pagination.Result[*vulnerability.FindingGroup], error) {
	var empty pagination.Result[*vulnerability.FindingGroup]
	if !validGroupDimensions[groupBy] {
		return empty, fmt.Errorf("%w: invalid group_by: %s", shared.ErrValidation, groupBy)
	}
	actor, err := filterActor(ctx, s.dataScope, c)
	if err != nil {
		return empty, err
	}
	where, err := filterspec.CompileFrom(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFieldsF, actor, groupsArgOffset)
	if err != nil {
		return empty, err
	}
	tid := actor.TenantID()
	filter := vulnerability.NewFindingFilter()
	filter.TenantID = &tid
	filter.Compiled = where
	return s.findingRepo.ListFindingGroups(ctx, tid, groupBy, filter, page)
}

// MaxExportRows caps one findings export, streamed in the request. A larger
// set is narrowed with the filter: exports past the cap are not offered yet
// (they will run as a background operation with a download link).
const MaxExportRows = 10000

type findingExportRepo interface {
	ExportSortedWhere(ctx context.Context, w *filterspec.Where, slotKey string, limit int,
		emit func([]*vulnerability.Finding) error) (int, bool, error)
}

// ExportResult describes a finished export.
type ExportResult struct {
	Rows      int
	Truncated bool
}

// ExportFindingsBySpec streams every finding a decoded filter selects, as
// the caller, to emit in batches, in the filter's sort (the list's order),
// up to MaxExportRows. One export runs per tenant and user across replicas
// (vulnerability.ErrExportInProgress otherwise). Every export that starts is
// audit-logged with the filter's field and operator names and the sort
// (never filter values) and the row count, whether it completes or not.
func (s *VulnerabilityService) ExportFindingsBySpec(
	ctx context.Context, c FilterCaller, spec *filterspec.Spec, format string, actx audit.AuditContext,
	emit func([]*vulnerability.Finding) error,
) (ExportResult, error) {
	var res ExportResult
	repo, ok := s.findingRepo.(findingExportRepo)
	if !ok {
		return res, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return res, err
	}
	where, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
	if err != nil {
		return res, err
	}
	res.Rows, res.Truncated, err = repo.ExportSortedWhere(ctx, where, c.TenantID+":"+c.UserID, MaxExportRows, emit)
	if errors.Is(err, vulnerability.ErrExportInProgress) {
		return res, err
	}
	s.auditExport(ctx, actx, spec, format, res, err)
	return res, err
}

// auditExport records a findings export: who, the filter shape (field and
// operator names only, so no hostnames or free text land in the audit log),
// the sort, the format and how many rows left the system.
func (s *VulnerabilityService) auditExport(ctx context.Context, actx audit.AuditContext, spec *filterspec.Spec, format string, res ExportResult, err error) {
	if s.auditService == nil {
		return
	}
	shape := make([]string, 0, len(spec.Leaves()))
	for _, l := range spec.Leaves() {
		shape = append(shape, l.Field+":"+string(l.Op))
	}
	sortKeys := make([]string, 0, len(spec.Sort))
	for _, k := range spec.Sort {
		if k.Desc {
			sortKeys = append(sortKeys, "-"+k.Field)
		} else {
			sortKeys = append(sortKeys, k.Field)
		}
	}
	ev := audit.NewSuccessEvent(auditdom.ActionDataExported, auditdom.ResourceTypeFinding, "findings").
		WithMessage(fmt.Sprintf("Exported %d findings (%s)", res.Rows, format)).
		WithMetadata("rows", res.Rows).
		WithMetadata("truncated", res.Truncated).
		WithMetadata("max_rows", MaxExportRows).
		WithMetadata("format", format).
		WithMetadata("filter", shape).
		WithMetadata("sort", sortKeys).
		WithMetadata("search", spec.Q != "").
		WithSeverity(auditdom.SeverityMedium)
	if err != nil {
		ev = ev.WithMetadata("incomplete", true)
	}
	if lerr := s.auditService.LogEvent(ctx, actx, ev); lerr != nil {
		s.logger.Warn("audit findings export failed", "error", lerr)
	}
}

// relatedCVEsArgOffset is the first placeholder FindRelatedCVEs leaves to the
// filter ($1 tenant, $2 source CVE).
const relatedCVEsArgOffset = 3

// GetRelatedCVEsBySpec lists the CVEs sharing a component with cveID among
// the findings a decoded filter selects, as the caller. The source CVE's
// components come only from findings the caller may see (its visibility,
// without the filter), so an out-of-scope CVE reveals nothing.
func (s *FindingActionsService) GetRelatedCVEsBySpec(
	ctx context.Context, c FilterCaller, cveID string, spec *filterspec.Spec,
) ([]vulnerability.RelatedCVE, error) {
	if err := validateCVEID(cveID); err != nil {
		return nil, err
	}
	actor, err := filterActor(ctx, s.dataScope, c)
	if err != nil {
		return nil, err
	}
	filterW, err := filterspec.CompileFrom(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFieldsF, actor, relatedCVEsArgOffset)
	if err != nil {
		return nil, err
	}
	visW, err := filterspec.CompileFrom(&filterspec.Spec{}, vulnerability.FindingFieldsF, actor, filterW.NextArg)
	if err != nil {
		return nil, err
	}
	tid := actor.TenantID()
	filter := vulnerability.NewFindingFilter()
	filter.TenantID = &tid
	filter.Compiled = filterW
	filter.CompiledVisibility = visW
	return s.findingRepo.FindRelatedCVEs(ctx, tid, cveID, filter)
}

type findingFacetRepo interface {
	CountFacetsWhere(ctx context.Context, w *filterspec.Where, preds []string) ([]int64, error)
	CountFacetsWhereCapped(ctx context.Context, w *filterspec.Where, preds []string) ([]int64, error)
	RelatedFindingsExceed(ctx context.Context, relation, tenantID, userID string, n int) (bool, error)
}

// countFacets counts each predicate, exactly or capped. A capped count is at
// most vulnerability.FindingCountCap, and over[i] says that more match.
func countFacets(ctx context.Context, repo findingFacetRepo, where *filterspec.Where, preds []string, capped bool) (counts []int64, over []bool, err error) {
	count := repo.CountFacetsWhere
	if capped {
		count = repo.CountFacetsWhereCapped
	}
	if counts, err = count(ctx, where, preds); err != nil {
		return nil, nil, err
	}
	over = make([]bool, len(counts))
	for i, n := range counts {
		if capped && n > vulnerability.FindingCountCap {
			counts[i], over[i] = vulnerability.FindingCountCap, true
		}
	}
	return counts, over, nil
}

// QuickViewCount is one quick view with its count for the caller.
type QuickViewCount struct {
	Key    string
	Params string
	Count  int64
	// InformationalHidden, for a view that leaves informational findings
	// out, is how many it leaves out (the same params with
	// informational=true); nil for the other views.
	InformationalHidden *int64
	// Capped and HiddenCapped are set on a capped count when more findings
	// match than the number (vulnerability.FindingCountCap) says.
	Capped       bool
	HiddenCapped bool
}

// FindingViewSettingsReader reads the organization's findings work-view
// defaults (*tenant.TenantService).
type FindingViewSettingsReader interface {
	GetFindingViewSettings(ctx context.Context, tenantID string) (*tenantdom.FindingViewSettings, error)
}

// SetFindingViewSettings wires the organization defaults of the work views
// (nil: informational findings are left out unless the member chose).
func (s *VulnerabilityService) SetFindingViewSettings(r FindingViewSettingsReader) {
	s.findingViewSettings = r
}

// IncludeInformational resolves whether the caller's work views show
// informational findings: their own choice (memberChoice, nil = none), else
// the organization's default, else no. A failed settings read falls back to
// no (the default) and is logged: it only shapes a view, never access.
func (s *VulnerabilityService) IncludeInformational(ctx context.Context, tenantID string, memberChoice *bool) bool {
	if memberChoice != nil {
		return *memberChoice
	}
	if s.findingViewSettings == nil {
		return false
	}
	fv, err := s.findingViewSettings.GetFindingViewSettings(ctx, tenantID)
	if err != nil {
		s.logger.Warn("read finding view settings", "tenant_id", tenantID, "error", err)
		return false
	}
	return fv != nil && fv.IncludeInformational
}

// CountQuickViews counts every built-in quick view (vulnerability
// FindingQuickViews) for the caller: one statement, plus one for the views
// about the caller and one for their team, each read by id when those
// findings are few (narrowToRelated). Each view's params
// are parsed with the strict findings registry and compiled as facets over
// the caller's scoped WHERE (the list's own default branch rule), so a
// count equals the total GET /findings?<params> returns to the same caller.
// includeInformational shapes the work views (IncludeInformational). It
// fails closed like every filtered read.
func (s *VulnerabilityService) CountQuickViews(ctx context.Context, c FilterCaller, includeInformational bool) ([]QuickViewCount, error) {
	return s.CountQuickViewsOf(ctx, c, includeInformational, nil)
}

// CountQuickViewsOf is CountQuickViews for the named views only (nil: every
// view but those counted on request), in display order; an unknown key is
// ignored. The Inbox summary
// counts its four finding queues this way: the same params and the same
// compile path as the quick views, without the facets it does not show.
func (s *VulnerabilityService) CountQuickViewsOf(ctx context.Context, c FilterCaller, includeInformational bool, keys []string) ([]QuickViewCount, error) {
	return s.CountQuickViewsIn(ctx, c, includeInformational, "", keys, false)
}

// CountQuickViewsIn is CountQuickViewsOf under a practice view of the list
// (vulnerability.PracticeViewParams; "" is the list's default view,
// vulnerabilities): the practice is the list's scope, so each count equals the
// list the view opens under the practice the person is looking at. capped
// stops each count at vulnerability.FindingCountCap and marks it.
func (s *VulnerabilityService) CountQuickViewsIn(ctx context.Context, c FilterCaller, includeInformational bool, practiceView string, keys []string, capped bool) ([]QuickViewCount, error) {
	practiceParams, err := vulnerability.PracticeViewParams(practiceView)
	if err != nil {
		return nil, fmt.Errorf("%w: unknown practice view", shared.ErrValidation)
	}
	repo, ok := s.findingRepo.(findingFacetRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	views := vulnerability.FindingQuickViewsOf(includeInformational, keys)
	if len(views) == 0 {
		return []QuickViewCount{}, nil
	}
	parse := func(key, params string) (*filterspec.Spec, error) {
		q, perr := url.ParseQuery(params)
		if perr != nil {
			return nil, fmt.Errorf("quick view %s: %w", key, perr)
		}
		spec, perr := filterspec.ParseValues(q, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if perr != nil {
			return nil, fmt.Errorf("quick view %s: %w", key, perr)
		}
		return spec, nil
	}
	base, err := parse("practice", practiceParams)
	if err != nil {
		return nil, err
	}
	// The views about the caller's own or team's findings are each counted in
	// a statement of their own.
	groups := map[string][]int{}
	for i, v := range views {
		q, perr := url.ParseQuery(v.Params)
		if perr != nil {
			return nil, fmt.Errorf("quick view %s: %w", v.Key, perr)
		}
		rel := q.Get("related_to")
		groups[rel] = append(groups[rel], i)
	}
	out := make([]QuickViewCount, len(views))
	for _, rel := range slices.Sorted(maps.Keys(groups)) {
		idx := groups[rel]
		facets := make([]*filterspec.Spec, 0, 2*len(idx))
		for _, i := range idx {
			spec, perr := parse(views[i].Key, views[i].Params)
			if perr != nil {
				return nil, perr
			}
			facets = append(facets, spec)
		}
		// hiddenAt[n] is the facet that counts what view idx[n] leaves out
		// (-1: none).
		hiddenAt := make([]int, len(idx))
		for n, i := range idx {
			hiddenAt[n] = -1
			v := views[i]
			if !strings.Contains(v.Params, vulnerability.ExcludeInformationalParam) {
				continue
			}
			hidden, perr := parse(v.Key, strings.Replace(v.Params, vulnerability.ExcludeInformationalParam, "informational=true", 1))
			if perr != nil {
				return nil, perr
			}
			hiddenAt[n] = len(facets)
			facets = append(facets, hidden)
		}
		where, preds, cerr := filterspec.CompileFacets(vulnerability.WithFindingDefaults(base), facets, vulnerability.FindingFields, actor)
		if cerr != nil {
			return nil, cerr
		}
		byID, cerr := readByID(ctx, repo, rel, actor.TenantID().String(), c.UserID)
		if cerr != nil {
			return nil, cerr
		}
		counts, over, cerr := countFacets(ctx, repo, narrowToRelated(where, byID, actor.TenantID().String(), c.UserID), preds, capped)
		if cerr != nil {
			return nil, cerr
		}
		for n, i := range idx {
			out[i] = QuickViewCount{Key: views[i].Key, Params: views[i].Params, Count: counts[n], Capped: over[n]}
			if j := hiddenAt[n]; j >= 0 {
				hidden := counts[j]
				out[i].InformationalHidden, out[i].HiddenCapped = &hidden, over[j]
			}
		}
	}
	return out, nil
}

// readByID is rel when the findings related to the caller that way are few
// enough to read by their ids, else "". Every count would pay for every id, so
// with more than a count ever shows, reading all findings and stopping at the
// first matches is the cheaper way.
func readByID(ctx context.Context, repo findingFacetRepo, rel, tenantID, userID string) (string, error) {
	if rel == "" || userID == "" {
		return "", nil
	}
	many, err := repo.RelatedFindingsExceed(ctx, rel, tenantID, userID, vulnerability.FindingCountCap)
	if err != nil || many {
		return "", err
	}
	return rel, nil
}

// narrowToRelated narrows a count about the caller's own or team's findings
// (rel "me" or "my_team") to the ids of those findings, so PostgreSQL starts
// from them and reads nothing for a person who has none. The count keeps the
// related_to condition and every visibility rule; this only says where to
// look. Any other rel, and a caller who is no user, is unchanged.
func narrowToRelated(w *filterspec.Where, rel, tenantID, userID string) *filterspec.Where {
	ids := vulnerability.RelatedFindingIDsSQL(rel,
		"$"+strconv.Itoa(w.NextArg), "$"+strconv.Itoa(w.NextArg+1))
	if ids == "" || userID == "" {
		return w
	}
	out := *w
	out.SQL = w.SQL + " AND findings.id = ANY(ARRAY(" + ids + "))"
	out.Args = append(append([]any(nil), w.Args...), tenantID, userID)
	out.NextArg = w.NextArg + 2
	return &out
}

// CountSpecs counts the findings each decoded filter selects, as the caller,
// in one statement (facet counts over the caller's visibility). It backs the
// counts beside pinned views in the sidebar.
func (s *VulnerabilityService) CountSpecs(ctx context.Context, c FilterCaller, specs []*filterspec.Spec) ([]int64, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	repo, ok := s.findingRepo.(findingFacetRepo)
	if !ok {
		return nil, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return nil, err
	}
	// Each filter takes the list's defaults itself: a view of out-of-scope or
	// branch-only findings counts what it lists.
	facets := make([]*filterspec.Spec, len(specs))
	for i, spec := range specs {
		facets[i] = vulnerability.WithFindingDefaults(spec)
	}
	where, preds, err := filterspec.CompileFacets(&filterspec.Spec{}, facets, vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}
	return repo.CountFacetsWhere(ctx, where, preds)
}

// CountSpecCapped counts the findings one filter selects, as the caller, and
// stops at vulnerability.FindingCountCap. The filter is the condition of the
// read itself, so its indexes serve it.
func (s *VulnerabilityService) CountSpecCapped(ctx context.Context, c FilterCaller, spec *filterspec.Spec) (int64, error) {
	repo, ok := s.findingRepo.(findingFacetRepo)
	if !ok {
		return 0, errNoFindingWhereRepo
	}
	actor, err := s.FilterActor(ctx, c)
	if err != nil {
		return 0, err
	}
	fields := vulnerability.FindingFields
	if c.Fields != nil {
		fields = c.Fields
	}
	where, preds, err := filterspec.CompileFacets(vulnerability.WithFindingDefaults(spec), []*filterspec.Spec{{}}, fields, actor)
	if err != nil {
		return 0, err
	}
	counts, err := repo.CountFacetsWhereCapped(ctx, withAITLP(where, c.PentestAIAllowTLP), preds)
	if err != nil {
		return 0, err
	}
	return counts[0], nil
}

// PracticeCounts is the caller's findings per practice
// (docs/architecture/finding-practices.md) under one filter.
type PracticeCounts struct {
	// Total is every finding the filter selects, whatever its practice.
	Total int64
	// ByPractice is the count per practice, every practice present.
	ByPractice map[vulnerability.Practice]int64
}

// CountPractices counts, as the caller, the findings each practice holds
// under spec with its practice condition removed (the counts beside the
// findings list's practice switch), in one statement: facets over the
// caller's scoped WHERE, so a count never reaches outside the caller's
// tenant, data scope or pentest membership, and each count equals the total
// of the same list with that practice.
func (s *VulnerabilityService) CountPractices(ctx context.Context, c FilterCaller, spec *filterspec.Spec, capped bool) (*PracticeCounts, error) {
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
	base := spec.Without("practice")
	practices := vulnerability.AllPractices()
	facets := make([]*filterspec.Spec, 0, len(practices)+1)
	facets = append(facets, &filterspec.Spec{})
	for _, p := range practices {
		facets = append(facets, &filterspec.Spec{Root: &filterspec.Node{Leaf: &filterspec.Leaf{
			Field: "practice", Op: filterspec.OpIn, Values: []any{p.String()},
		}}})
	}
	where, preds, err := filterspec.CompileFacets(vulnerability.WithFindingDefaults(base), facets, vulnerability.FindingFields, actor)
	if err != nil {
		return nil, err
	}
	counts, _, err := countFacets(ctx, repo, withAITLP(where, c.PentestAIAllowTLP), preds, capped)
	if err != nil {
		return nil, err
	}
	out := &PracticeCounts{Total: counts[0], ByPractice: make(map[vulnerability.Practice]int64, len(practices))}
	for i, p := range practices {
		out.ByPractice[p] = counts[i+1]
	}
	return out, nil
}
