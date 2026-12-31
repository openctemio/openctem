package handler

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/domain/advisory"
	"github.com/openctemio/openctem/server/pkg/domain/ioc"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatactor"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// mcpThreatReader is what the emerging threats pages read.
type mcpThreatReader interface {
	List(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, f threatalert.ListFilter) ([]threatalert.Alert, int, threatalert.Summary, error)
	Get(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, id shared.ID) (*threatalert.Detail, error)
}

// mcpIndicatorReader and mcpMatchReader are what the indicators page reads.
type mcpIndicatorReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*ioc.Indicator, error)
	ListByTenant(ctx context.Context, tenantID shared.ID, limit, offset int) ([]*ioc.Indicator, error)
}

type mcpMatchReader = IOCMatchLister

// mcpActorReader is what the threat groups page reads.
type mcpActorReader interface {
	ListActors(ctx context.Context, tenantID string, filter threatactor.Filter, page pagination.Pagination) (pagination.Result[*threatactor.ThreatActor], error)
}

func (h *MCPHandler) buildThreatTools() []mcpTool {
	return []mcpTool{
		{
			Name: "list_threats",
			Description: "The Emerging threats page: vulnerabilities in the news that newly affect assets the person can see, with score, level, state and " +
				"host counts. Without filters: open ones, highest score first. Then get_threat for one of them." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"view":{"type":"string","enum":["affected","unsure","closed"],"description":"affected: a confirmed or likely host; unsure: version not known"},` +
				`"state":{"type":"string","enum":["open","all","new","acknowledged","remediating","not_affected","resolved"],"description":"default open"},` +
				`"level":{"type":"string","enum":["immediate","digest","listed"]},` +
				`"tier":{"type":"string","enum":["confirmed","possible"]},` +
				`"internet_facing":{"type":"boolean","description":"true: only with an internet-facing asset"},` +
				`"kev":{"type":"boolean","description":"true: only known exploited"},` +
				`"search":{"type":"string","maxLength":100,"description":"CVE id or title"},` +
				mcpPagingSchema + `}}`),
			Class:        aipolicy.ClassInternal,
			RequiredPerm: string(permission.VulnerabilitiesRead),
			Module:       moduledom.ModuleThreatIntel,
			Found:        true,
			Find: []string{fieldThreat, "emerging threat", "zero-day", "new vulnerability", "what is new",
				"mối đe dọa", "mối đe dọa mới", "lỗ hổng mới", "có gì mới"},
			call: h.toolListThreats,
		},
		{
			Name: "get_threat",
			Description: "One emerging threat: why it has its score, what is recommended, exploitation, what changed, and the affected assets the person can see. " +
				"For its findings call list_findings with the CVE." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"threat_id":{"type":"string","format":"uuid","description":"id from list_threats"}},"required":["threat_id"]}`),
			Class:        aipolicy.ClassInternal,
			RequiredPerm: string(permission.VulnerabilitiesRead),
			Module:       moduledom.ModuleThreatIntel,
			Found:        true,
			Find:         []string{fieldThreat, "emerging threat", "what should we do", "chi tiết mối đe dọa", "cần làm gì"},
			call:         h.toolGetThreat,
		},
	}
}

type threatListArgs struct {
	View     string `json:"view"`
	State    string `json:"state"`
	Level    string `json:"level"`
	Tier     string `json:"tier"`
	Internet bool   `json:"internet_facing"`
	KEV      bool   `json:"kev"`
	Search   string `json:"search"`
	Page     int    `json:"page"`
	Limit    int    `json:"limit"`
}

func (h *MCPHandler) toolListThreats(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a threatListArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	q := url.Values{"view": {a.View}, argState: {a.State}, "level": {a.Level}, "tier": {a.Tier},
		"kev": {strconv.FormatBool(a.KEV)}, argSearch: {strings.TrimSpace(a.Search)}}
	if a.Internet {
		q.Set("exposure", "internet")
	}
	f, problem := emergingFilter(q)
	if problem != "" {
		return nil, toolInputError{problem}
	}
	f.Page, f.PerPage = pageOf(a.Page, a.Limit)
	tid, scope, err := h.viewerScope(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	items, total, sum, err := h.reads.Threats.List(ctx, tid, scope, f)
	if err != nil {
		return nil, err
	}
	rows := make([]mcpThreat, 0, len(items))
	for i := range items {
		rows = append(rows, h.toThreat(&items[i], tenantID))
	}
	meta := pageMeta(pagination.Pagination{Page: f.Page, PerPage: f.PerPage}, int64(total))
	meta["counts"] = sum
	calculatedAt(meta)
	h.noteScope(ctx, tenantID, meta)
	return untrustedResult(map[string]any{"threats": rows}, meta), nil
}

func (h *MCPHandler) viewerScope(ctx context.Context, tenantID string) (shared.ID, *shared.DataScope, error) {
	tid, err := mcpTenant(tenantID)
	if err != nil {
		return tid, nil, err
	}
	scope, err := h.reads.Scope.Resolve(ctx, tid)
	return tid, scope, err
}

type mcpThreat struct {
	EmergingThreatSummary
	ConsoleURL string `json:"console_url,omitempty"`
}

func (h *MCPHandler) toThreat(a *threatalert.Alert, tenantID string) mcpThreat {
	return mcpThreat{EmergingThreatSummary: toEmergingSummary(a), ConsoleURL: h.consoleURL("/emerging-threats/"+a.ID.String(), tenantID)}
}

// mcpThreatDetail is the page of a threat without the note a person wrote and
// without the ids of findings and tasks.
type mcpThreatDetail struct {
	mcpThreat
	RecommendedAction   string         `json:"recommended_action"`
	Rejected            bool           `json:"rejected,omitempty"`
	Description         string         `json:"description,omitempty"`
	CVSSScore           *float64       `json:"cvss_score,omitempty"`
	PublishedAt         *time.Time     `json:"published_at,omitempty"`
	KEVDateAdded        string         `json:"kev_date_added,omitempty"`
	Exploitation        string         `json:"exploitation"`
	ExploitationSources []string       `json:"exploitation_sources"`
	Assets              mcpPartList    `json:"assets"`
	Timeline            mcpPartList    `json:"timeline"`
	Card                *advisory.Card `json:"card,omitempty"`
}

type mcpThreatAsset struct {
	AssetID        string `json:"asset_id"`
	Name           string `json:"name"`
	Type           string `json:"type"`
	Tier           string `json:"tier"`
	Confidence     int    `json:"confidence"`
	InternetFacing bool   `json:"internet_facing"`
	Criticality    string `json:"criticality"`
	Product        string `json:"product,omitempty"`
	VersionSeen    string `json:"version_seen,omitempty"`
	FindingStatus  string `json:"finding_status,omitempty"`
	InTask         bool   `json:"in_task"`
}

func (h *MCPHandler) toolGetThreat(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	arg, err := uuidArg(raw, "threat_id")
	if err != nil {
		return nil, err
	}
	id, err := shared.IDFromString(arg)
	if err != nil {
		return nil, toolInputError{"threat_id must be a UUID"}
	}
	tid, scope, err := h.viewerScope(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	d, err := h.reads.Threats.Get(ctx, tid, scope, id)
	if err != nil {
		return nil, err
	}
	full := toEmergingDetail(d)
	assets := make([]mcpThreatAsset, 0, len(full.Assets))
	for _, a := range full.Assets {
		assets = append(assets, mcpThreatAsset{AssetID: a.AssetID, Name: a.AssetName, Type: a.AssetType, Tier: a.Tier, Confidence: a.Confidence,
			InternetFacing: a.InternetFacing, Criticality: a.Criticality, Product: a.Product, VersionSeen: a.VersionSeen,
			FindingStatus: a.FindingStatus, InTask: a.TaskID != ""})
	}
	out := mcpThreatDetail{mcpThreat: h.toThreat(&d.Alert, tenantID), RecommendedAction: full.RecommendedAction, Rejected: full.Rejected,
		Description: full.Description, CVSSScore: full.CVSSScore, PublishedAt: full.PublishedAt, KEVDateAdded: full.KEVDateAdded,
		Exploitation: full.Exploitation, ExploitationSources: full.ExploitationSources, Assets: insideList(assets), Timeline: insideList(full.Timeline)}
	if d.Card != nil {
		// Who wrote and reviewed the card is not sent.
		card := *d.Card
		card.Review, card.History = advisory.Review{State: card.Review.State}, nil
		out.Card = &card
	}
	meta := map[string]any{fieldLeftOut: notSent("state_note", "findings", "tasks")}
	calculatedAt(meta)
	h.noteScope(ctx, tenantID, meta)
	if out.Assets.Truncated {
		meta[fieldSay] = figure(int64(mcpMaxInsideRows)) + " of " + figure(out.Assets.Total) +
			" systems. The rest: search_assets with this CVE."
	}
	return untrustedResult(map[string]any{fieldThreat: out}, meta), nil
}

func (h *MCPHandler) buildIndicatorTool() mcpTool {
	return mcpTool{
		Name: "list_indicators",
		Description: "The indicators of compromise the organization keeps (addresses, domains, hashes and so on), newest first. With matches true, " +
			"or with indicator_id, the times one was seen and the finding it opened again." + mcpUntrustedHint,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"matches":{"type":"boolean","description":"true: where indicators were seen, for all indicators"},` +
			`"indicator_id":{"type":"string","format":"uuid","description":"only the matches of this indicator"},` +
			`"page":{"type":"integer","minimum":1},"limit":{"type":"integer","minimum":1,"maximum":25,"description":"rows per page (default 25)"}}}`),
		Class:        aipolicy.ClassInternal,
		RequiredPerm: string(permission.ThreatIntelRead),
		Module:       moduledom.ModuleIOCs,
		Found:        true,
		Find: []string{"ioc", "indicator", "indicator of compromise", "malicious ip", "malicious domain", "hash",
			"chỉ dấu", "dấu hiệu xâm nhập", "ip độc hại", "tên miền độc hại"},
		call: h.toolListIndicators,
	}
}

type mcpIndicator struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	Source      string `json:"source,omitempty"`
	Active      bool   `json:"active"`
	Confidence  int    `json:"confidence"`
	FirstSeenAt string `json:"first_seen_at"`
	LastSeenAt  string `json:"last_seen_at"`
}

type mcpIndicatorMatch struct {
	IndicatorID string `json:"indicator_id"`
	Type        string `json:"type,omitempty"`
	Value       string `json:"value,omitempty"`
	FindingID   string `json:"finding_id,omitempty"`
	Reopened    bool   `json:"reopened"`
	MatchedAt   string `json:"matched_at"`
	ConsoleURL  string `json:"console_url,omitempty"`
}

type indicatorArgs struct {
	Matches     bool   `json:"matches"`
	IndicatorID string `json:"indicator_id"`
	Page        int    `json:"page"`
	Limit       int    `json:"limit"`
}

func (h *MCPHandler) toolListIndicators(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a indicatorArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	tid, err := mcpTenant(tenantID)
	if err != nil {
		return nil, err
	}
	page, limit := min(max(a.Page, 1), pagination.MaxPage), insideLimit(a.Limit)
	meta := map[string]any{fieldPage: page, fieldLimit: limit}
	calculatedAt(meta)
	if u := h.consoleURL("/threat-intel/iocs", tenantID); u != "" {
		meta["console_url"] = u
	}
	if a.Matches || a.IndicatorID != "" {
		return h.indicatorMatches(ctx, tid, a.IndicatorID, page, limit, meta)
	}
	// One more than asked for says whether there is a next page.
	list, err := h.reads.Indicators.ListByTenant(ctx, tid, limit+1, (page-1)*limit)
	if err != nil {
		return nil, err
	}
	list = nextPage(list, page, limit, meta)
	rows := make([]mcpIndicator, 0, len(list))
	for _, ind := range list {
		r := toIOCResponse(ind)
		rows = append(rows, mcpIndicator{ID: r.ID, Type: r.Type, Value: r.Value, Source: r.Source, Active: r.Active, Confidence: r.Confidence,
			FirstSeenAt: r.FirstSeenAt, LastSeenAt: r.LastSeenAt})
	}
	return untrustedResult(map[string]any{"indicators": rows}, meta), nil
}

// nextPage cuts rows read with one more than the page back to the page, and
// says in meta whether there is a next one.
func nextPage[T any](rows []T, page, limit int, meta map[string]any) []T {
	more := len(rows) > limit
	meta["has_more"] = more
	if more {
		meta["next_page"] = page + 1
		return rows[:limit]
	}
	return rows
}

func (h *MCPHandler) indicatorMatches(ctx context.Context, tid shared.ID, indicator string, page, limit int, meta map[string]any) (any, error) {
	scope, err := h.reads.Scope.Resolve(ctx, tid)
	if err != nil {
		return nil, err
	}
	reader, offset := h.reads.Matches, (page-1)*limit
	seen := h.reads.Scope.WithFindingViewer(ctx)
	var rows []ioc.MatchDetail
	if indicator != "" {
		id, idErr := shared.IDFromString(indicator)
		if idErr != nil {
			return nil, toolInputError{"indicator_id must be a UUID"}
		}
		if _, err = h.reads.Indicators.GetByID(ctx, tid, id); err != nil {
			return nil, err
		}
		rows, err = reader.ListMatchesByIOC(seen, tid, id, limit+1, offset, scope)
	} else {
		rows, err = reader.ListMatchesByTenant(seen, tid, limit+1, offset, scope)
	}
	if err != nil {
		return nil, err
	}
	rows = nextPage(rows, page, limit, meta)
	ids := make([]string, 0, len(rows))
	for _, m := range rows {
		if m.FindingID != nil {
			ids = append(ids, m.FindingID.String())
		}
	}
	readable, err := h.readableFindings(ctx, tid.String(), ids)
	if err != nil {
		return nil, err
	}
	out := make([]mcpIndicatorMatch, 0, len(rows))
	for _, m := range rows {
		r := toIOCMatchResponse(m)
		row := mcpIndicatorMatch{IndicatorID: r.IOCID, Type: r.IOCType, Value: r.IOCValue, Reopened: r.Reopened, MatchedAt: r.MatchedAt}
		if r.FindingID != nil {
			if readable[*r.FindingID] == nil {
				meta[mcpSomeLeftOut] = true
				continue
			}
			row.FindingID, row.ConsoleURL = *r.FindingID, h.findingURL(ctx, tid.String(), *r.FindingID)
		}
		out = append(out, row)
	}
	return untrustedResult(map[string]any{"matches": out}, meta), nil
}

func (h *MCPHandler) buildActorTool() mcpTool {
	return mcpTool{
		Name: "list_threat_actors",
		Description: "The threat groups the organization keeps, with their techniques, targets and references. " +
			"Filter by type or search a name." + mcpUntrustedHint,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"type":{"type":"string","enum":["apt","cybercrime","hacktivist","insider","nation_state","unknown"]},` +
			`"search":{"type":"string","maxLength":100},` + mcpPagingSchema + `}}`),
		Class:        aipolicy.ClassInternal,
		RequiredPerm: string(permission.ThreatIntelRead),
		Module:       moduledom.ModuleThreatIntel,
		Found:        true,
		Find:         []string{"threat actor", "apt", "threat group", "hacker group", "ttp", "nhóm tấn công", "tin tặc", "kỹ thuật tấn công"},
		call:         h.toolListThreatActors,
	}
}

type actorArgs struct {
	Type   string `json:"type"`
	Search string `json:"search"`
	Page   int    `json:"page"`
	Limit  int    `json:"limit"`
}

func (h *MCPHandler) toolListThreatActors(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a actorArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	var f threatactor.Filter
	switch t := threatactor.ActorType(a.Type); t {
	case "":
	case threatactor.ActorTypeAPT, threatactor.ActorTypeCybercrime, threatactor.ActorTypeHacktivist, threatactor.ActorTypeInsider,
		threatactor.ActorTypeNationState, threatactor.ActorTypeUnknown:
		f.ActorType = &t
	default:
		return nil, toolInputError{"type must be one of apt, cybercrime, hacktivist, insider, nation_state, unknown"}
	}
	if s := truncateQuery(strings.TrimSpace(a.Search), 100); s != "" {
		f.Search = &s
	}
	page := pagination.New(pageOf(a.Page, a.Limit))
	res, err := h.reads.Actors.ListActors(ctx, tenantID, f, page)
	if err != nil {
		return nil, err
	}
	rows := make([]ThreatActorResponse, 0, len(res.Data))
	for _, x := range res.Data {
		rows = append(rows, toThreatActorResponse(x))
	}
	meta := pageMeta(page, res.Total)
	calculatedAt(meta)
	if u := h.consoleURL("/threat-intel", tenantID); u != "" {
		meta["console_url"] = u
	}
	return untrustedResult(map[string]any{"threat_actors": rows}, meta), nil
}
