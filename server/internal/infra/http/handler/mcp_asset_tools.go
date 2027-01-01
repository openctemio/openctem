package handler

// MCP asset tools: search_assets (the inventory list) and get_asset (the
// asset page). Both read the same services as the console's asset list and
// asset page, as the connection's caller, so the tenant, the data scope and
// the private-program rule apply exactly as there; get_asset's sections are
// the asset page's endpoints' own responses (toAssetResponse,
// toChangePage, toLineageResponse, toResolvedPortsResponse).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	covdom "github.com/openctemio/openctem/server/pkg/domain/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/querylang"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// mcpAssetContext is the asset page's reads (*asset.AssetService). Each
// method resolves the asset in the request caller's data scope (out of
// scope is not found).
type mcpAssetContext interface {
	GetAssetInCallerScope(ctx context.Context, tenantID, assetID string) (*assetdom.Asset, error)
	GetCoverage(ctx context.Context, tenantID, assetID string) (*covdom.AssetView, error)
	ListAssetChanges(ctx context.Context, tenantID, assetID string, q assetdom.ChangeQuery) ([]assetdom.ChangeEvent, bool, error)
	GetResolvedPorts(ctx context.Context, tenantID, assetID string) (*assetdom.ResolvedPorts, error)
	GetLineage(ctx context.Context, tenantID, assetID string) (*assetdom.Lineage, error)
}

// MCPAssetFacts are the readers of the owners and technologies of an asset
// (the asset page's repositories). They do not check the caller: get_asset
// calls them only for an asset the caller already read.
type MCPAssetFacts struct {
	Technologies interface {
		ListByAsset(ctx context.Context, tenantID, assetID shared.ID) ([]assettech.Technology, error)
	}
	Owners interface {
		ListAssetOwnersWithNames(ctx context.Context, tenantID, assetID shared.ID) ([]*accesscontrol.AssetOwnerWithNames, error)
	}
}

// SetAssetFacts enables the sections owners and technologies.
func (h *MCPHandler) SetAssetFacts(f MCPAssetFacts) { h.assetFacts = f }

// SetAssetContext enables get_asset's page sections. webBase is the public
// web origin console_url links point to ("" leaves console_url out).
func (h *MCPHandler) SetAssetContext(c mcpAssetContext, webBase string) {
	h.assetCtx = c
	h.assetWebBase = strings.TrimRight(webBase, "/")
}

// assetConsoleURL is the asset page in the console, or "".
func (h *MCPHandler) assetConsoleURL(tenantID, id string) string {
	if h.assetWebBase == "" || id == "" {
		return ""
	}
	return weblink.Console(h.assetWebBase, "/assets/"+url.PathEscape(id), tenantID)
}

// maxAssetFactRows bounds the owners and technologies sections.
const maxAssetFactRows = 50

// get_asset sections, in the order the asset page shows them.
const (
	assetSecOverview     = "overview"
	assetSecFindings     = "findings"
	assetSecCoverage     = "coverage"
	assetSecPorts        = "ports"
	assetSecLineage      = "lineage"
	assetSecChanges      = "changes"
	assetSecOwners       = "owners"
	assetSecTechnologies = "technologies"
)

var assetSections = []string{assetSecOverview, assetSecFindings, assetSecCoverage, assetSecPorts, assetSecLineage, assetSecChanges, assetSecOwners, assetSecTechnologies}

// mcpAssetTopFindings is how many open findings get_asset lists.
const mcpAssetTopFindings = 10

// mcpAssetChangeLimit is how many changes get_asset lists (the page's first
// screen).
const mcpAssetChangeLimit = 20

func (h *MCPHandler) buildAssetTools() []mcpTool {
	return []mcpTool{
		{
			Name: "search_assets",
			Description: "Search the assets you can see, as the console's inventory: free text over name and " +
				"description, an IP or CIDR (assets inside it), a CVE (assets with an open finding of it), and filters " +
				"type, exposure, criticality, internet_facing, monitoring_state, scope_status, owner_id (user or group), " +
				"technology, has_findings, and filter in the search box syntax for every other inventory field " +
				"(domain, port, tag, liveness, last_seen...). Riskiest first, paged; each row has a console_url." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"filter":{"type":"string","description":"` + mcpFilterHint + `, e.g. type=subdomain domain=example.com last_seen<7d"},` +
				`"query":{"type":"string","description":"name or description text, an IP address, or a CIDR"},` +
				`"cve":{"type":"string","description":"a CVE id: assets with an open finding of it"},` +
				`"type":{"type":"string","description":"comma list of asset types, e.g. domain,subdomain,ip_address,service,repository"},` +
				`"exposure":{"type":"string","description":"comma list of public|private|restricted|isolated|unknown"},` +
				`"criticality":{"type":"string","description":"comma list of critical|high|medium|low|none"},` +
				`"internet_facing":{"type":"boolean"},` +
				`"monitoring_state":{"type":"string","description":"comma list, e.g. monitored,not_monitored,unvalidated"},` +
				`"scope_status":{"type":"string","description":"comma list of in_scope|not_covered|excluded|internal"},` +
				`"owner_id":{"type":"string","description":"a user or group UUID"},` +
				`"technology":{"type":"string","description":"comma list of technology names"},` +
				`"has_findings":{"type":"boolean"},` +
				`"page":{"type":"integer","description":"page number, from 1"},` +
				`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}}}`),
			RequiredPerm: string(permission.AssetsRead),
			call:         h.toolSearchAssets,
		},
		{
			Name: "get_asset",
			Description: "One asset as the console's asset page shows it, by asset_id or exact name. sections " +
				"(default all): overview (identity and attributes), findings (open findings by severity and the top " +
				"ones by priority, with ids), coverage (per capability: last run, gaps and causes), ports (open " +
				"ports and services of the addresses it resolves to), lineage (how it was discovered, parents), " +
				"changes (recent attribute changes), owners (teams, and whether a person is the primary owner; people are " +
				"not named), technologies. Each section is the asset page endpoint's own data; a section " +
				"you may not read says so. console_url links the page." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"asset_id":{"type":"string","format":"uuid"},` +
				`"name":{"type":"string","description":"exact asset name, when the id is not known"},` +
				`"sections":{"type":"array","items":{"type":"string","enum":["overview","findings","coverage","ports","lineage","changes","owners","technologies"]}}}}`),
			RequiredPerm: string(permission.AssetsRead),
			call:         h.toolGetAsset,
		},
	}
}

type assetSearchArgs struct {
	Filter          string `json:"filter"`
	Query           string `json:"query"`
	CVE             string `json:"cve"`
	Type            string `json:"type"`
	Exposure        string `json:"exposure"`
	Criticality     string `json:"criticality"`
	InternetFacing  *bool  `json:"internet_facing"`
	MonitoringState string `json:"monitoring_state"`
	ScopeStatus     string `json:"scope_status"`
	OwnerID         string `json:"owner_id"`
	Technology      string `json:"technology"`
	HasFindings     *bool  `json:"has_findings"`
	Page            int    `json:"page"`
	Limit           int    `json:"limit"`
}

// splitLowerList is a comma list, trimmed, lowercased, without empty items.
func splitLowerList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// mcpAssetSearchRow is one search_assets row.
type mcpAssetSearchRow struct {
	mcpAssetDTO
	SubType      string `json:"sub_type,omitempty"`
	FindingCount int    `json:"finding_count"`
	LastSeen     string `json:"last_seen,omitempty"`
	ConsoleURL   string `json:"console_url,omitempty"`
}

func (h *MCPHandler) toolSearchAssets(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a assetSearchArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	page, limit := pageOf(a.Page, a.Limit)
	// The arguments as the inventory list's params, so the list's own
	// registry validates them.
	q := url.Values{mcpParamSort: {"-risk_score"}, mcpParamPage: {fmt.Sprint(page)}, mcpParamPerPage: {fmt.Sprint(limit)}}
	set := func(k, v string) {
		if l := splitLowerList(v); len(l) > 0 {
			q.Set(k, strings.Join(l, ","))
		}
	}
	set("type", a.Type)
	set("exposure", a.Exposure)
	set("criticality", a.Criticality)
	set("monitoring_state", a.MonitoringState)
	set("scope_status", a.ScopeStatus)
	set("technology", a.Technology)
	if a.InternetFacing != nil {
		q.Set("internet_facing", fmt.Sprint(*a.InternetFacing))
	}
	if a.HasFindings != nil {
		q.Set("has_findings", fmt.Sprint(*a.HasFindings))
	}
	if id := strings.TrimSpace(a.OwnerID); id != "" {
		if _, err := shared.IDFromString(id); err != nil {
			return nil, toolInputError{"owner_id must be a UUID"}
		}
		q.Set("owner", id)
	}
	// An IP or a CIDR finds the address assets inside it; other text is the
	// list's search.
	switch t := strings.TrimSpace(a.Query); {
	case t == "":
	case net.ParseIP(t) != nil, strings.Contains(t, "/") && isCIDR(t):
		q.Set("ip", t)
	default:
		q.Set("q", t)
	}
	if c := strings.TrimSpace(a.CVE); c != "" {
		if !middleware.HasPermission(ctx, string(permission.FindingsRead)) {
			return nil, toolInputError{"the cve filter reads findings; search without it. " + sayMissing(ctx, false, string(permission.FindingsRead))}
		}
		ids, err := h.assetIDsWithOpenCVE(ctx, tenantID, c)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			meta := pageMeta(pagination.Pagination{Page: page, PerPage: limit}, 0)
			h.noteScope(ctx, tenantID, meta)
			return untrustedResult(map[string]any{"assets": []mcpAssetSearchRow{}}, meta), nil
		}
		q.Set("id", strings.Join(ids, ","))
	}
	spec, err := filterspec.ParseValues(q, assetlist.Fields, filterspec.Options{Unknown: filterspec.UnknownStrict, NoAliases: true})
	if err != nil {
		return nil, filterInputError(err)
	}
	if spec, err = withMCPFilter(ctx, tenantID, querylang.Assets, assetlist.Fields, spec, a.Filter); err != nil {
		return nil, err
	}
	caller := asset.ListCaller{TenantID: tenantID, UserID: actingUser(ctx), IsAdmin: callerIsAdmin(ctx), APIKey: middleware.ReadsOnOwnScope(ctx)}
	res, err := h.assets.ListAssetsWhere(ctx, caller, asset.ListQuery{Spec: spec})
	if err != nil {
		return nil, filterInputError(err)
	}
	rows := make([]mcpAssetSearchRow, 0, len(res.Data))
	for _, as := range res.Data {
		row := mcpAssetSearchRow{mcpAssetDTO: toAssetDTO(as), SubType: as.SubType(), FindingCount: as.FindingCount(),
			ConsoleURL: h.assetConsoleURL(tenantID, as.ID().String())}
		if ls := as.LastSeen(); !ls.IsZero() {
			row.LastSeen = ls.UTC().Format("2006-01-02T15:04:05Z")
		}
		rows = append(rows, row)
	}
	meta := pageMeta(pagination.Pagination{Page: page, PerPage: limit}, res.Total)
	if res.Capped {
		meta["total_capped"] = true
	}
	h.noteScope(ctx, tenantID, meta)
	return untrustedResult(map[string]any{"assets": rows}, meta), nil
}

func isCIDR(s string) bool {
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// assetIDsWithOpenCVE is the assets of the caller's open findings of a CVE,
// from the findings list as the same caller (at most a page of them, the
// most the asset list takes by id).
func (h *MCPHandler) assetIDsWithOpenCVE(ctx context.Context, tenantID, cve string) ([]string, error) {
	spec, err := filterspec.ParseValues(url.Values{"cve_id": {strings.ToUpper(cve)}, "state": {"open"}, "per_page": {"100"}},
		vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict, NoAliases: true})
	if err != nil {
		return nil, filterInputError(err)
	}
	aiTLPs, err := h.aiAllowedTLPs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	caller := h.filterCaller(ctx, tenantID)
	caller.PentestAIAllowTLP = aiTLPs
	res, err := h.findings.ListFindingsBySpec(ctx, caller, spec)
	if err != nil {
		return nil, filterInputError(err)
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(res.Data))
	for _, f := range res.Data {
		if id := f.AssetID().String(); !seen[id] && !f.AssetID().IsZero() {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

type getAssetArgs struct {
	AssetID  string   `json:"asset_id"`
	Name     string   `json:"name"`
	Sections []string `json:"sections"`
}

// mcpSectionError is a section the caller may not read or that failed: the
// rest of the asset is still returned.
type mcpSectionError struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// noAccessSection stands in for a part of an answer the caller may not read.
// It says so in words, so the part never reads as empty, and whose right is
// missing.
func noAccessSection(ctx context.Context, what string, perm permission.Permission) mcpSectionError {
	return mcpSectionError{Error: mcpErrPermissionDenied, Message: "no access: this connection may not read " + what +
		". It does not mean there are none. " + sayMissing(ctx, false, string(perm))}
}

func (h *MCPHandler) toolGetAsset(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a getAssetArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if h.assetCtx == nil {
		return nil, toolInputError{"asset details are not available on this server"}
	}
	want := map[string]bool{}
	for _, s := range a.Sections {
		s = strings.ToLower(strings.TrimSpace(s))
		if !containsString(assetSections, s) {
			return nil, toolInputError{"unknown section " + s + "; one of " + strings.Join(assetSections, ", ")}
		}
		want[s] = true
	}
	if len(want) == 0 {
		for _, s := range assetSections {
			want[s] = true
		}
	}
	id, candidates, err := h.resolveAssetRef(ctx, tenantID, a.AssetID, a.Name)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return untrustedResult(map[string]any{"candidates": candidates},
			map[string]any{"note": "the name matches several assets you can see; call get_asset with one asset_id"}), nil
	}
	// The asset itself, in the caller's scope: out of scope is not found.
	as, err := h.assetCtx.GetAssetInCallerScope(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	out, outside := map[string]any{}, middleware.IsDelegatedCredential(ctx)
	if want[assetSecOverview] {
		o := toAssetResponse(as)
		if outside {
			o = overviewWithoutPeople(o)
		}
		out[assetSecOverview] = o
	}
	if want[assetSecFindings] {
		out[assetSecFindings] = h.assetFindingsSection(ctx, tenantID, id)
	}
	if want[assetSecCoverage] {
		out[assetSecCoverage] = sectionOf(h.assetCtx.GetCoverage(ctx, tenantID, id))
	}
	if want[assetSecPorts] {
		if p, perr := h.assetCtx.GetResolvedPorts(ctx, tenantID, id); perr != nil {
			out[assetSecPorts] = sectionError(perr)
		} else {
			out[assetSecPorts] = toResolvedPortsResponse(p)
		}
	}
	if want[assetSecLineage] {
		if l, lerr := h.assetCtx.GetLineage(ctx, tenantID, id); lerr != nil {
			out[assetSecLineage] = sectionError(lerr)
		} else {
			out[assetSecLineage] = toLineageResponse(l)
		}
	}
	if want[assetSecChanges] {
		events, more, cerr := h.assetCtx.ListAssetChanges(ctx, tenantID, id, assetdom.ChangeQuery{Limit: mcpAssetChangeLimit})
		switch {
		case cerr != nil:
			out[assetSecChanges] = sectionError(cerr)
		case outside:
			out[assetSecChanges] = changesWithoutPeople(toChangePage(events, more))
		default:
			out[assetSecChanges] = toChangePage(events, more)
		}
	}
	if want[assetSecOwners] {
		out[assetSecOwners] = sectionOf(h.assetOwners(ctx, as))
	}
	if want[assetSecTechnologies] {
		out[assetSecTechnologies] = sectionOf(h.assetTechnologies(ctx, as))
	}
	meta := map[string]any{"asset_id": id, "status_note": mcpStatusNote}
	if u := h.assetConsoleURL(tenantID, id); u != "" {
		meta["console_url"] = u
	}
	return untrustedResult(out, meta), nil
}

type mcpAssetOwners struct {
	HasPrimaryOwner bool        `json:"has_primary_owner"`
	People          int         `json:"people"`
	Teams           mcpPartList `json:"teams"`
}

// assetOwners says who owns the asset without naming a person: an outside
// application gets no names of people (docs/specs/mcp-missing-facts.md).
func (h *MCPHandler) assetOwners(ctx context.Context, as *assetdom.Asset) (mcpAssetOwners, error) {
	var out mcpAssetOwners
	if h.assetFacts.Owners == nil {
		return out, errPartNotAvailable
	}
	list, err := h.assetFacts.Owners.ListAssetOwnersWithNames(ctx, as.TenantID(), as.ID())
	if err != nil {
		return out, err
	}
	var teams []string
	for _, o := range list {
		if o.OwnershipType() == accesscontrol.OwnershipPrimary {
			out.HasPrimaryOwner = true
		}
		switch {
		case o.UserID() != nil:
			out.People++
		case o.GroupName != "":
			teams = append(teams, o.GroupName)
		}
	}
	out.Teams = partListOf(teams, maxAssetFactRows)
	return out, nil
}

func (h *MCPHandler) assetTechnologies(ctx context.Context, as *assetdom.Asset) (mcpPartList, error) {
	if h.assetFacts.Technologies == nil {
		return mcpPartList{}, errPartNotAvailable
	}
	list, err := h.assetFacts.Technologies.ListByAsset(ctx, as.TenantID(), as.ID())
	if err != nil {
		return mcpPartList{}, err
	}
	rows := make([]AssetTechnologyBrief, 0, len(list))
	for _, t := range list {
		rows = append(rows, AssetTechnologyBrief{Name: t.Name, Version: t.Version, Category: string(t.Category)})
	}
	return partListOf(rows, maxAssetFactRows), nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// sectionOf returns a section's value, or its error as a section error.
func sectionOf[T any](v T, err error) any {
	if err != nil {
		return sectionError(err)
	}
	return v
}

// sectionError says why a section is missing without any internal detail.
func sectionError(err error) mcpSectionError {
	return mcpSectionError{Error: classifyMCPError(err).Code}
}

// resolveAssetRef returns the asset id to read: the given id, or the one
// asset the caller can see with exactly that name. Several matches return
// them as candidates (at most a page) and no id.
func (h *MCPHandler) resolveAssetRef(ctx context.Context, tenantID, id, name string) (string, []mcpAssetSearchRow, error) {
	if id = strings.TrimSpace(id); id != "" {
		if _, err := shared.IDFromString(id); err != nil {
			return "", nil, toolInputError{"asset_id must be a UUID"}
		}
		return id, nil, nil
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, toolInputError{"asset_id or name is required"}
	}
	res, err := h.assets.ListAssets(ctx, asset.ListAssetsInput{
		TenantID: tenantID, ActingUserID: actingUser(ctx), IsAdmin: callerIsAdmin(ctx), Name: name, Page: 1, PerPage: mcpMaxLimit,
	})
	if err != nil {
		return "", nil, err
	}
	var exact []mcpAssetSearchRow
	for _, as := range res.Data {
		if strings.EqualFold(as.Name(), name) {
			exact = append(exact, mcpAssetSearchRow{mcpAssetDTO: toAssetDTO(as), SubType: as.SubType(),
				FindingCount: as.FindingCount(), ConsoleURL: h.assetConsoleURL(tenantID, as.ID().String())})
		}
	}
	switch len(exact) {
	case 0:
		return "", nil, errMCPNotFound
	case 1:
		return exact[0].ID, nil, nil
	default:
		return "", exact, nil
	}
}

// assetFindingsSection is the asset's open findings by severity and the
// top ones by priority, from the findings list as the same caller (so the
// asset page's findings tab and this section count the same findings).
func (h *MCPHandler) assetFindingsSection(ctx context.Context, tenantID, assetID string) any {
	// The findings list's own permission, as on the asset page.
	if !middleware.HasPermission(ctx, string(permission.FindingsRead)) {
		return noAccessSection(ctx, "findings", permission.FindingsRead)
	}
	aiTLPs, err := h.aiAllowedTLPs(ctx, tenantID)
	if err != nil {
		return sectionError(err)
	}
	caller := h.filterCaller(ctx, tenantID)
	caller.PentestAIAllowTLP = aiTLPs
	q := url.Values{"asset_id": {assetID}, "state": {"open"}, "per_page": {"10"}}
	spec, err := filterspec.ParseValues(q, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict, NoAliases: true})
	if err != nil {
		return sectionError(err)
	}
	stats, err := h.findings.GetFindingStatsBySpec(ctx, caller, spec)
	if err != nil {
		return sectionError(err)
	}
	spec.PerPage = mcpAssetTopFindings
	list, err := h.findings.ListFindingsBySpec(ctx, caller, spec)
	if err != nil {
		return sectionError(err)
	}
	top := make([]mcpFindingDTO, 0, len(list.Data))
	for _, f := range list.Data {
		dto := toFindingDTO(f, "", h.wholeAddresses(ctx, f))
		dto.ConsoleURL = h.findingURL(ctx, tenantID, dto.ID)
		top = append(top, dto)
	}
	section := map[string]any{
		"open": stats.OpenCount, "open_by_severity": severityCounts(stats.OpenBySeverity), "kev_open": stats.KevOpen,
		"top": top, "more": list.Total > int64(len(top)),
	}
	if hasFindingFlags(top) {
		section["flags_note"] = mcpFlagsNote
	}
	return section
}
