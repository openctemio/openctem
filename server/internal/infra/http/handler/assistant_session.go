package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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

func (s *personSession) Call(ctx context.Context, name string, args json.RawMessage) assistantapp.ToolResult {
	res := s.tools.Call(ctx, name, args)
	return assistantapp.ToolResult{Text: res.Text, ErrorCode: res.ErrorCode, ErrorMessage: res.ErrorMessage}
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
		names: []string{"display_title", recordTitleField}},
	assistantapp.RefAsset:    {list: "/api/v1/assets", one: "/api/v1/assets/", href: "/assets/", names: []string{assetNameField}},
	assistantapp.RefCampaign: {one: "/api/v1/pentest/campaigns/", href: "/pentest/campaigns/", names: []string{assetNameField}},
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
		out[ref] = assistantapp.Record{Label: guardString(label, mcpMaxTitleRunes), Href: route.href + ref.ID}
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

// refused reports an answer that means "not yours to read", as opposed to a
// check that failed.
func refused(err error) bool {
	//errmap:ok not an answer: decides whether a citation is left out
	return errors.Is(err, shared.ErrNotFound) || errors.Is(err, shared.ErrForbidden)
}
