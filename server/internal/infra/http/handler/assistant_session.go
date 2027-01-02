package handler

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// personSession is the assistant's only way to data: one person's own
// request. It implements assistant.Session (docs/architecture/ai-assistant.md).
type personSession struct {
	tools SessionTools
	read  personRead

	mu   sync.Mutex
	drop context.CancelFunc
}

func newPersonSession(mcp *MCPHandler, router func() http.Handler, r *http.Request) *personSession {
	read := personReader(router, r)
	t := mcp.SessionTools(r)
	findings := mcp.sessionFindingTools()
	t.extra = slices.Concat(findings, mcp.sessionAssetTools(findings[0]), assistantRESTTools(read))
	return &personSession{tools: t, read: read}
}

// Refresh runs the request's own session checks again.
func (s *personSession) Refresh(ctx context.Context) (context.Context, error) {
	fresh, cancel, err := middleware.RecheckSession(ctx)
	switch {
	case errors.Is(err, middleware.ErrSessionRecheck):
		return nil, assistantapp.ErrSessionEnded
	case err != nil:
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drop != nil {
		s.drop() // the previous context is no longer the person's current one
	}
	s.drop = cancel
	return fresh, nil
}

// Close releases the last refreshed context.
func (s *personSession) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drop != nil {
		s.drop()
		s.drop = nil
	}
}

func (s *personSession) Tools(ctx context.Context) []assistantapp.Tool {
	list := s.tools.List(ctx)
	out := make([]assistantapp.Tool, 0, len(list))
	for _, t := range list {
		out = append(out, assistantapp.Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema, Class: t.Class})
	}
	return out
}

func (s *personSession) Closed(ctx context.Context) []assistantapp.Area { return s.tools.Closed(ctx) }

func (s *personSession) Call(ctx context.Context, name string, args json.RawMessage) assistantapp.ToolResult {
	res := s.tools.Call(ctx, name, args)
	return assistantapp.ToolResult{Text: res.Text, List: s.sameList(ctx, res.Text), ErrorCode: res.ErrorCode, ErrorMessage: res.ErrorMessage}
}

// sameList is the console's findings list for what a result counted, only when
// that list, read as the person, has the same total: a result can leave out
// what may not go to an AI provider, and the person would see another number.
// It is read with what the page adds, so the page shows that number too.
func (s *personSession) sameList(ctx context.Context, result string) string {
	var r struct {
		List       string           `json:"console_list"`
		Total      int64            `json:"total"`
		Open       json.RawMessage  `json:"open"`
		OpenCounts map[string]int64 `json:"open_by_severity"`
	}
	if json.Unmarshal([]byte(result), &r) != nil || r.List == "" {
		return ""
	}
	// Only the counts have open_by_severity: their list is the open ones, and
	// the figure said is open.work, or open itself where there is no block.
	// A list holds its own total, whatever block is beside it.
	if r.OpenCounts != nil {
		var block struct {
			Work *int64 `json:"work"`
		}
		var n int64
		switch {
		case json.Unmarshal(r.Open, &block) == nil && block.Work != nil:
			r.Total = *block.Work
		case json.Unmarshal(r.Open, &n) == nil:
			r.Total = n
		default:
			return ""
		}
	}
	list, err := url.ParseQuery(r.List)
	if err != nil {
		return ""
	}
	page := findingsPage(list)
	if page == "" {
		return ""
	}
	if n, err := s.countFindings(ctx, list); err != nil || n != r.Total {
		return ""
	}
	return page
}

// countFindings asks the API, as the person, how many findings the page shows
// for a query of the list. What it adds is for the API and never part of the
// page's address.
func (s *personSession) countFindings(ctx context.Context, query url.Values) (int64, error) {
	list := maps.Clone(query)
	list.Set(mcpParamPerPage, "1")
	if !list.Has(argStatus) {
		list.Set("status_not", string(vulnerability.FindingStatusDraft)+","+string(vulnerability.FindingStatusInReview))
	}
	body, err := s.read(ctx, "/api/v1/findings?"+list.Encode())
	if err != nil {
		return 0, err
	}
	var got struct {
		Total int64 `json:"total"`
	}
	err = json.Unmarshal(body, &got)
	return got.Total, err
}

// Parameters of the Findings page (pkg/weblink/query_values.json).
const (
	paramPractice      = "practice"
	paramPracticeNot   = "practice_not"
	paramInformational = "informational"
	paramSeverity      = "severity"
)

// findingsPage is the address of the Findings page that shows what a query of
// its list selects, "" when the page cannot. Where the address is silent the
// page fills in its defaults (web: lib/state-lens.ts, practice.ts and
// quick-views.ts of features/findings), so what the query leaves open is said.
func findingsPage(list url.Values) string {
	q := url.Values{}
	for k, v := range list {
		q[k] = slices.Clone(v)
	}
	if !q.Has(argState) {
		q.Set(argState, "all")
	}
	switch not := q.Get(paramPracticeNot); {
	case strings.Contains(q.Get(paramPractice), ","), not != "" && (not != practiceCompliance || q.Has(paramPractice)):
		return "" // the page's switch holds one practice, or all but compliance
	case not == "" && !q.Has(paramPractice):
		q.Set(paramPractice, "all")
	}
	// The page never leaves informational ones out of named severities, and has
	// no filter for them alone but the severity.
	severity := q.Get(paramSeverity)
	switch q.Get(paramInformational) {
	case queryParamTrue:
		if severity != "" {
			return ""
		}
		q.Del(paramInformational)
		q.Set(paramSeverity, string(vulnerability.SeverityInfo))
	case queryParamFalse:
		if severity == "" {
			break
		}
		for _, s := range strings.Split(severity, ",") {
			if s == string(vulnerability.SeverityInfo) || s == string(vulnerability.SeverityNone) {
				return ""
			}
		}
		q.Del(paramInformational)
	default:
		if severity == "" {
			q.Set(paramInformational, queryParamTrue)
		}
	}
	return "/findings?" + q.Encode()
}

// recordRoute is how one record type is read back and where it opens.
type recordRoute struct {
	list  string // list endpoint taking ?id=a,b ("" = one by one)
	one   string // endpoint of one record, the id appended
	href  string // console page, the id appended
	names []string
}

const recordTitleField = "title"

var recordRoutes = map[string]recordRoute{
	assistantapp.RefFinding: {list: "/api/v1/findings", one: "/api/v1/findings/", href: "/findings/",
		names: []string{recordTitleField, "display_title"}},
	assistantapp.RefAsset:    {list: "/api/v1/assets", one: "/api/v1/assets/", href: "/assets/", names: []string{assetNameField}},
	assistantapp.RefCampaign: {one: "/api/v1/pentest/campaigns/", href: "/campaigns/", names: []string{assetNameField}},
	assistantapp.RefScan:     {one: "/api/v1/scans/", href: "/scans/", names: []string{assetNameField}},
	assistantapp.RefSensor:   {one: "/api/v1/sensors/", href: "/sensors?sensor=", names: []string{assetNameField}},
}

// maxSingleReads is how many records one check asks for by themselves. The
// others count as closed to the person, which hides the answers that use them.
const maxSingleReads = 100

// recordBatch is how many ids one list read asks for.
const recordBatch = 50

// Records reads each ref through its own endpoint as the person: what the
// endpoint does not return them is absent. Lists go first, in batches; a
// record its list leaves out by default (a finding on another branch) is
// then asked for by itself.
func (s *personSession) Records(ctx context.Context, refs []assistantapp.Ref) (map[assistantapp.Ref]assistantapp.Record, error) {
	out := make(map[assistantapp.Ref]assistantapp.Record, len(refs))
	add := func(ref assistantapp.Ref, route recordRoute, row map[string]json.RawMessage) {
		label := ""
		for _, n := range route.names {
			if _ = json.Unmarshal(row[n], &label); label != "" {
				break
			}
		}
		rec := assistantapp.Record{Label: guardString(label, mcpMaxTitleRunes), Href: route.href + ref.ID}
		if ref.Type == assistantapp.RefFinding {
			rec.Severity, rec.Asset = findingFacts(row)
			_ = json.Unmarshal(row["sla_deadline"], &rec.Due)
		}
		out[ref] = rec
	}
	byType := map[string][]string{}
	for _, ref := range refs {
		byType[ref.Type] = append(byType[ref.Type], ref.ID)
	}
	for typ, ids := range byType {
		route, ok := recordRoutes[typ]
		if !ok || route.list == "" {
			continue
		}
		for len(ids) > 0 {
			n := min(len(ids), recordBatch)
			q := url.Values{"id": {strings.Join(ids[:n], ",")}, mcpParamPerPage: {"100"}}
			ids = ids[n:]
			body, err := s.read(ctx, route.list+"?"+q.Encode())
			if refused(err) {
				continue // the whole type is closed to the person
			}
			if err != nil {
				return nil, err
			}
			var page struct {
				Data []map[string]json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(body, &page); err != nil {
				return nil, err
			}
			for _, row := range page.Data {
				var id string
				if json.Unmarshal(row["id"], &id) == nil {
					add(assistantapp.Ref{Type: typ, ID: id}, route, row)
				}
			}
		}
	}
	single := 0
	for _, ref := range refs {
		route, ok := recordRoutes[ref.Type]
		if _, have := out[ref]; have || !ok {
			continue
		}
		if single++; single > maxSingleReads {
			break
		}
		body, err := s.read(ctx, route.one+url.PathEscape(ref.ID))
		if refused(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var row map[string]json.RawMessage
		if err := json.Unmarshal(body, &row); err != nil {
			return nil, err
		}
		add(ref, route, row)
	}
	return out, nil
}

// findingFacts are the severity and the asset a finding has now.
func findingFacts(row map[string]json.RawMessage) (severity, asset string) {
	var sev vulnerability.Severity
	if json.Unmarshal(row["severity"], &sev) == nil && sev.IsValid() {
		severity = string(sev)
	}
	var a struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(row["asset"], &a) == nil {
		asset = guardString(a.Name, mcpMaxTitleRunes)
	}
	return severity, asset
}

// refused reports an answer that means "not yours to read", as opposed to a
// check that failed.
func refused(err error) bool {
	//errmap:ok not an answer: decides whether a citation is left out
	return errors.Is(err, shared.ErrNotFound) || errors.Is(err, shared.ErrForbidden)
}
