package handler

// One list of campaigns across kinds (docs/architecture/campaigns.md): Test
// campaigns (pentest) and Fix campaigns (remediation). Each kind is read
// through its own service with its own visibility rule, so this list never
// shows a campaign the kind's own list would hide:
//
//   - Test: needs pentest:campaigns:read and the pentest module; a caller who
//     is not an administrator sees only the campaigns they are on the team
//     of, and a client sees no finding counts or progress.
//   - Fix: needs findings:remediation:read and the remediation module; a
//     restricted caller sees the campaigns they created or own and those with
//     a task holding a finding in their data scope; summaries count only
//     their scope.
//
// The two kinds are merged newest first: each kind is read from its first row
// up to the end of the requested page and the merged rows are sliced, so the
// order is exact; the page depth is capped (maxCampaignListDepth).

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	campaignjobapp "github.com/openctemio/openctem/server/internal/app/campaignjob"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/campaign"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// maxCampaignListDepth is the deepest row (page × per_page) the merged list
// serves; narrow the list with filters beyond it.
const maxCampaignListDepth = 1000

// moduleReadable reports whether a tenant may read a module (the module
// gate of each kind's own routes).
type moduleReadable interface {
	IsReadable(ctx context.Context, tenantID, moduleID string) bool
}

// CampaignsHandler serves GET /api/v1/campaigns.
type CampaignsHandler struct {
	pentest *PentestHandler             // nil: no Test kind
	fix     *RemediationCampaignHandler // nil: no Fix kind
	modules moduleReadable              // nil: every module readable
	logger  *logger.Logger

	// testNames and fixNames answer GET /campaigns/{id} (campaigns_resolve.go).
	testNames testCampaignNames
	fixNames  fixCampaignNames

	// jobs serves the jobs of a campaign (campaign_jobs_handler.go).
	jobs    *campaignjobapp.Service
	jobKeys idempotency.Store
}

// NewCampaignsHandler creates the campaigns list handler. modules may be nil.
func NewCampaignsHandler(p *PentestHandler, f *RemediationCampaignHandler, modules moduleReadable, log *logger.Logger) *CampaignsHandler {
	h := &CampaignsHandler{pentest: p, fix: f, modules: modules, logger: log}
	if p != nil {
		h.testNames = pentestCampaignNames{p.service}
	}
	if f != nil {
		h.fixNames = fixCampaignNamesOf{f.service}
	}
	return h
}

// CampaignListItem is one campaign of any kind.
type CampaignListItem struct {
	Kind string `json:"kind" enums:"test,fix"`
	ID   string `json:"id"`
	// Type is the campaign type key (pentest, red_team, ..., fix, emergency).
	Type   string `json:"type"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// Stage is the kind-neutral step: plan, work, report, verify, follow_up,
	// closed, on_hold, canceled.
	Stage     string     `json:"stage" enums:"plan,work,report,verify,follow_up,closed,on_hold,canceled"`
	StartDate *time.Time `json:"start_date,omitempty"`
	// EndDate is the end of a Test campaign's window or a Fix campaign's due date.
	EndDate  *time.Time `json:"end_date,omitempty"`
	LeadID   string     `json:"lead_id,omitempty"`
	LeadName string     `json:"lead_name,omitempty"`
	// Progress in percent; omitted when the caller may not see it (a client).
	Progress *float64 `json:"progress,omitempty"`
	// OpenItems: Fix: live tasks in the caller's scope. Test: omitted.
	OpenItems *int `json:"open_items,omitempty"`
	// MyRole is the caller's role on a Test campaign team ("" when not on it).
	MyRole    string    `json:"my_role,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CampaignListResponse is a page of campaigns plus which kinds the caller can see.
type CampaignListResponse struct {
	pagination.Result[CampaignListItem]
	// Kinds are the kinds this caller may list (test, fix).
	Kinds []string `json:"kinds"`
}

type campaignListQuery struct {
	kinds  map[campaign.Kind]bool
	types  []string
	stages []campaign.Stage
	search string
}

// List lists campaigns of every kind the caller may read.
// @Summary      List campaigns of every kind
// @Description  Test (pentest) and Fix (remediation) campaigns in one list, newest first. Each kind follows its own access rule: Test needs pentest:campaigns:read and lists only campaigns the caller is on the team of (administrators see all); Fix needs findings:remediation:read and follows the caller's data scope. Without stage, open campaigns are listed (not closed or canceled). page × per_page is capped at 1000.
// @Tags         Campaigns
// @Produce      json
// @Param        kind      query  string  false  "test or fix"
// @Param        type      query  string  false  "Comma-separated type keys"
// @Param        stage     query  string  false  "Comma-separated stages: plan, work, report, verify, follow_up, closed, on_hold, canceled"
// @Param        search    query  string  false  "Name contains"
// @Param        page      query  int     false  "Page"
// @Param        per_page  query  int     false  "Per page (max 100)"
// @Success      200  {object}  CampaignListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns [get]
func (h *CampaignsHandler) List(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	page, ok := listPageMax(w, r, 20, 100)
	if !ok {
		return
	}
	if page.Page*page.PerPage > maxCampaignListDepth {
		apierror.BadRequest("page too deep: narrow the list with filters").WriteJSON(w)
		return
	}
	q, err := parseCampaignListQuery(r)
	if err != nil {
		campaignFilterError(err).WriteJSON(w)
		return
	}

	allowed := h.allowedKinds(r, tenantID)
	kinds := make([]string, 0, 2)
	for _, k := range []campaign.Kind{campaign.KindTest, campaign.KindFix} {
		if allowed[k] {
			kinds = append(kinds, string(k))
		}
	}
	if len(kinds) == 0 {
		apierror.Forbidden("no campaign kind is readable").WriteJSON(w)
		return
	}

	depth := pagination.Pagination{Page: 1, PerPage: page.Page * page.PerPage}
	var (
		tests []*pentest.Campaign
		fixes []*remediation.Campaign
		total int64
	)
	if f, run := testFilter(q, allowed[campaign.KindTest], r); run {
		res, err := h.pentest.service.ListCampaigns(ctx, tenantID, f, depth)
		if err != nil {
			h.pentest.handleError(w, err)
			return
		}
		tests, total = res.Data, total+res.Total
	}
	if f, run := fixFilter(q, allowed[campaign.KindFix]); run {
		res, err := h.fix.service.ListCampaignRows(ctx, tenantID, f, depth)
		if err != nil {
			h.fix.handleError(w, err)
			return
		}
		fixes, total = res.Data, total+res.Total
	}

	rows := mergeCampaignRows(tests, fixes)
	start := min(page.Offset(), len(rows))
	end := min(start+page.PerPage, len(rows))
	rows = rows[start:end]

	items, err := h.buildItems(r, tenantID, rows)
	if err != nil {
		h.fix.handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, CampaignListResponse{
		Result: pagination.NewResult(items, total, page),
		Kinds:  kinds,
	})
}

// allowedKinds is which kinds the caller may list: the kind's read
// permission and its module.
func (h *CampaignsHandler) allowedKinds(r *http.Request, tenantID string) map[campaign.Kind]bool {
	ctx := r.Context()
	readable := func(module string) bool { return h.modules == nil || h.modules.IsReadable(ctx, tenantID, module) }
	return map[campaign.Kind]bool{
		campaign.KindTest: (h.pentest != nil || h.testNames != nil) && middleware.HasPermission(ctx, permission.PentestCampaignsRead.String()) && readable(moduledom.ModulePentest),
		campaign.KindFix:  (h.fix != nil || h.fixNames != nil) && middleware.HasPermission(ctx, permission.RemediationRead.String()) && readable(moduledom.ModuleRemediation),
	}
}

func parseCampaignListQuery(r *http.Request) (campaignListQuery, error) {
	v := r.URL.Query()
	q := campaignListQuery{kinds: map[campaign.Kind]bool{}, search: strings.TrimSpace(v.Get(campaignFilterSearch))}
	if len(q.search) > 200 {
		return q, campaignQueryError{field: campaignFilterSearch}
	}
	if k := v.Get(campaignFilterKind); k != "" {
		kind := campaign.Kind(k)
		if !kind.Valid() {
			return q, campaignQueryError{field: campaignFilterKind}
		}
		q.kinds[kind] = true
	}
	for _, t := range splitCampaignList(v.Get(campaignFilterType)) {
		if _, ok := campaign.Lookup(t); !ok {
			return q, campaignQueryError{field: campaignFilterType}
		}
		q.types = append(q.types, t)
	}
	for _, s := range splitCampaignList(v.Get(campaignFilterStage)) {
		st := campaign.Stage(s)
		if !slices.Contains(campaign.AllStages(), st) {
			return q, campaignQueryError{field: campaignFilterStage}
		}
		q.stages = append(q.stages, st)
	}
	if len(q.stages) == 0 {
		for _, st := range campaign.AllStages() {
			if st.Open() {
				q.stages = append(q.stages, st)
			}
		}
	}
	return q, nil
}

func splitCampaignList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" && len(out) < 20 {
			out = append(out, p)
		}
	}
	return out
}

// The list filters a refused request can name, and the response parameter
// that carries the name.
const (
	campaignFilterSearch = "search"
	campaignFilterKind   = "kind"
	campaignFilterType   = "type"
	campaignFilterStage  = "stage"
	campaignFilterParam  = "field"
)

// campaignFilterError answers a refused list filter: the parser names the
// filter, the sentence comes from the registered code.
func campaignFilterError(err error) *apierror.Error {
	field := ""
	var qe campaignQueryError
	if errors.As(err, &qe) {
		field = qe.field
	}
	return apierror.FromCode(apierror.CodeInvalidFilter).WithParams(apierror.Params{campaignFilterParam: field})
}

// campaignQueryError names the list filter that was refused. Its text is for
// logs only; the response carries the field, never this text.
type campaignQueryError struct{ field string }

func (e campaignQueryError) Error() string { return "invalid campaign list filter: " + e.field }

// typesOf keeps the requested types of kind; ok is false when types were
// asked for and none is of this kind (the kind is then left out).
func typesOf(kind campaign.Kind, types []string) (out []string, ok bool) {
	if len(types) == 0 {
		return nil, true
	}
	for _, t := range types {
		if campaign.ValidFor(kind, t) {
			out = append(out, t)
		}
	}
	return out, len(out) > 0
}

func wantKind(q campaignListQuery, k campaign.Kind) bool {
	return len(q.kinds) == 0 || q.kinds[k]
}

func testFilter(q campaignListQuery, allowed bool, r *http.Request) (pentest.CampaignFilter, bool) {
	f := pentest.CampaignFilter{}
	if !allowed || !wantKind(q, campaign.KindTest) {
		return f, false
	}
	types, ok := typesOf(campaign.KindTest, q.types)
	if !ok {
		return f, false
	}
	f.Types = types
	for _, st := range testStatuses {
		if slices.Contains(q.stages, campaign.TestStage(string(st))) {
			f.Statuses = append(f.Statuses, st)
		}
	}
	if len(f.Statuses) == 0 {
		return f, false
	}
	f.IncludeArchived = slices.Contains(f.Statuses, pentest.CampaignStatusArchived)
	if q.search != "" {
		s := q.search
		f.Search = &s
	}
	// The pentest list's own rule: anyone but an administrator sees the
	// campaigns they are on the team of.
	if !middleware.IsAdmin(r.Context()) {
		uid := middleware.GetUserID(r.Context())
		f.UserID = &uid
	}
	return f, true
}

func fixFilter(q campaignListQuery, allowed bool) (remediation.CampaignFilter, bool) {
	f := remediation.CampaignFilter{NewestFirst: true}
	if !allowed || !wantKind(q, campaign.KindFix) {
		return f, false
	}
	types, ok := typesOf(campaign.KindFix, q.types)
	if !ok {
		return f, false
	}
	f.Types = types
	for _, st := range fixStatuses {
		if slices.Contains(q.stages, campaign.FixStage(string(st))) {
			f.Statuses = append(f.Statuses, st)
		}
	}
	if len(f.Statuses) == 0 {
		return f, false
	}
	if q.search != "" {
		s := q.search
		f.Search = &s
	}
	return f, true
}

var (
	testStatuses = []pentest.CampaignStatus{
		pentest.CampaignStatusPlanning, pentest.CampaignStatusInProgress, pentest.CampaignStatusReporting,
		pentest.CampaignStatusOnHold, pentest.CampaignStatusCompleted, pentest.CampaignStatusCanceled,
		pentest.CampaignStatusArchived,
	}
	fixStatuses = []remediation.CampaignStatus{
		remediation.CampaignStatusDraft, remediation.CampaignStatusActive,
		remediation.CampaignStatusCompleted, remediation.CampaignStatusCanceled,
	}
)

// campaignRow is one row of the merged list.
type campaignRow struct {
	test *pentest.Campaign
	fix  *remediation.Campaign
}

func (c campaignRow) createdAt() time.Time {
	if c.test != nil {
		return c.test.CreatedAt()
	}
	return c.fix.CreatedAt()
}

func (c campaignRow) id() string {
	if c.test != nil {
		return c.test.ID().String()
	}
	return c.fix.ID().String()
}

// mergeCampaignRows merges two newest-first lists into one, newest first
// (ties: higher id first, as each kind's own order).
func mergeCampaignRows(tests []*pentest.Campaign, fixes []*remediation.Campaign) []campaignRow {
	rows := make([]campaignRow, 0, len(tests)+len(fixes))
	for _, t := range tests {
		rows = append(rows, campaignRow{test: t})
	}
	for _, f := range fixes {
		rows = append(rows, campaignRow{fix: f})
	}
	slices.SortStableFunc(rows, func(a, b campaignRow) int {
		if c := b.createdAt().Compare(a.createdAt()); c != 0 {
			return c
		}
		return cmp.Compare(b.id(), a.id())
	})
	return rows
}

// buildItems builds the page's items, enriching each kind through its own
// handler (team, progress, client redaction; summaries over the scope).
func (h *CampaignsHandler) buildItems(r *http.Request, tenantID string, rows []campaignRow) ([]CampaignListItem, error) {
	var (
		tests []CampaignResponse
		fixes []*remediation.Campaign
	)
	for _, row := range rows {
		if row.test != nil {
			tests = append(tests, toCampaignResponse(row.test))
		} else {
			fixes = append(fixes, row.fix)
		}
	}
	testItems := map[string]CampaignListItem{}
	if len(tests) > 0 {
		h.pentest.batchEnrichCampaignResponses(r, tenantID, tests)
		for i := range tests {
			redactCampaignForClient(r, &tests[i])
			testItems[tests[i].ID] = testListItem(tests[i])
		}
	}
	fixItems := map[string]CampaignListItem{}
	if len(fixes) > 0 {
		views, err := h.fix.service.CampaignViews(r.Context(), fixes)
		if err != nil {
			return nil, err
		}
		for _, v := range views {
			resp := toRemediationCampaignResp(v)
			fixItems[resp.ID] = fixListItem(resp)
		}
	}
	items := make([]CampaignListItem, 0, len(rows))
	for _, row := range rows {
		if row.test != nil {
			items = append(items, testItems[row.id()])
		} else {
			items = append(items, fixItems[row.id()])
		}
	}
	h.nameFixLeads(r.Context(), tenantID, items)
	return items, nil
}

// nameFixLeads fills the lead's name of the Fix campaigns on a page, as a Test
// campaign's lead already has it. One query names every owner of the page, and
// only current members of the caller's organization are named: an owner who
// left, or belongs to another organization, stays unnamed (the id alone). A
// failed lookup leaves the page unnamed instead of failing it.
func (h *CampaignsHandler) nameFixLeads(ctx context.Context, tenantID string, items []CampaignListItem) {
	if h.fix == nil || h.fix.memberNames == nil {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	ids := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, it := range items {
		if it.Kind == string(campaign.KindFix) && it.LeadID != "" && !seen[it.LeadID] {
			seen[it.LeadID] = true
			ids = append(ids, it.LeadID)
		}
	}
	if len(ids) == 0 {
		return
	}
	names, err := h.fix.memberNames.MemberNames(ctx, tid, ids)
	if err != nil {
		h.logger.Warn("campaigns list: owner names", "error", logger.SanitizeError(err))
		return
	}
	for i := range items {
		if items[i].Kind == string(campaign.KindFix) {
			items[i].LeadName = names[items[i].LeadID]
		}
	}
}

func testListItem(c CampaignResponse) CampaignListItem {
	it := CampaignListItem{
		Kind: string(campaign.KindTest), ID: c.ID, Type: c.Type, Name: c.Name, Status: c.Status,
		Stage:     string(campaign.TestStage(c.Status)),
		StartDate: parseDatePtr(c.StartDate), EndDate: parseDatePtr(c.EndDate),
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
	for _, m := range c.TeamMembers {
		if m.Role == string(pentest.CampaignRoleLead) {
			it.LeadID, it.LeadName = m.ID, m.Name
			break
		}
	}
	if c.CurrentUserRole != nil {
		it.MyRole = *c.CurrentUserRole
	}
	// A client's progress is redacted (0 and no finding counts): leave it out.
	if c.FindingsCount != nil {
		p := c.Progress
		it.Progress = &p
	}
	return it
}

func fixListItem(c RemediationCampaignResponse) CampaignListItem {
	p, open := c.Summary.Progress, c.Summary.LiveTasks
	return CampaignListItem{
		Kind: string(campaign.KindFix), ID: c.ID, Type: c.Type, Name: c.Name, Status: c.Status,
		Stage:     string(campaign.FixStage(c.Status)),
		StartDate: c.StartDate, EndDate: c.DueDate,
		LeadID:   c.AssignedTo,
		Progress: &p, OpenItems: &open,
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}

// parseDatePtr reads a YYYY-MM-DD (or RFC 3339) campaign date.
func parseDatePtr(s *string) *time.Time {
	if s == nil || *s == "" {
		return nil
	}
	for _, layout := range []string{"2006-01-02", time.RFC3339} {
		if t, err := time.Parse(layout, *s); err == nil {
			return &t
		}
	}
	return nil
}
