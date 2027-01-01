package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// An answer that was cut, moved or past the end says so.

func TestAListSaysWhereItWasCut(t *testing.T) {
	h := newFullMCP()
	said := func(args string, page, limit int, total int64) string {
		t.Helper()
		tool := &mcpTool{Name: "rows", call: func(context.Context, string, json.RawMessage) (any, error) {
			return untrustedResult(map[string]any{"rows": []string{}}, pageMeta(pagination.Pagination{Page: page, PerPage: limit}, total)), nil
		}}
		text, terr := h.execTool(context.Background(), wtTenant, tool, json.RawMessage(args))
		if terr != nil {
			t.Fatalf("%s: %v", args, terr)
		}
		var got struct {
			Say string `json:"say"`
		}
		if err := json.Unmarshal(text, &got); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if got.Say != "" && !strings.HasPrefix(string(text), `{"say":`) {
			t.Errorf("say is not first: %s", text)
		}
		return got.Say
	}
	for _, c := range []struct {
		args        string
		page, limit int
		total       int64
		want        string
	}{
		{`{"limit":500}`, 1, 100, 1240, "100 is the most in one answer; 100 of 1,240 are here."},
		{`{"limit":500,"page":13}`, 13, 100, 1240, "100 is the most in one answer; 40 of 1,240 are here."},
		{`{"page":40}`, 40, 25, 760, "Page 40 is past the end. There are 31 pages."},
		{`{"page":2}`, 2, 25, 20, "Page 2 is past the end. There is 1 page."},
		// Nothing was cut: everything is here, or it is what was asked for.
		{`{"limit":500}`, 1, 100, 60, ""},
		{`{"limit":10}`, 1, 10, 1240, ""},
		{`{}`, 1, 25, 1240, ""},
		{`{"page":2}`, 2, 25, 0, ""},
	} {
		if got := said(c.args, c.page, c.limit, c.total); got != c.want {
			t.Errorf("%s of %d: say %q, want %q", c.args, c.total, got, c.want)
		}
	}
}

func TestMyWorkSaysThatSinceWasMoved(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	ask := func(since time.Time) string {
		t.Helper()
		text, isErr := callTool(t, h, "user-1", []string{"pentest:campaigns:read"}, "my_work", `{"since":"`+since.Format(time.RFC3339)+`"}`)
		if isErr {
			t.Fatalf("my_work: %s", text)
		}
		var got struct {
			Say string `json:"say"`
		}
		if err := json.Unmarshal([]byte(text), &got); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		return got.Say
	}
	now := time.Now().UTC()
	want := "since moved to " + now.Add(-90*24*time.Hour).Format("2 January 2006") + ": 90 days is the most."
	if got := ask(now.AddDate(-2, 0, 0)); got != want {
		t.Errorf("say %q, want %q", got, want)
	}
	if got := ask(now.AddDate(0, 0, -30)); got != "" {
		t.Errorf("say %q for a time within reach", got)
	}
}

type threatOfSystems struct {
	mcpThreatReader
	systems int
}

func (r threatOfSystems) Get(context.Context, shared.ID, *shared.DataScope, shared.ID) (*threatalert.Detail, error) {
	return &threatalert.Detail{Assets: make([]threatalert.AssetView, r.systems)}, nil
}

type wholeScope struct{ mcpViewerScope }

func (wholeScope) Resolve(context.Context, shared.ID) (*shared.DataScope, error) { return nil, nil }

func TestAThreatSaysHowManySystemsAreNotListed(t *testing.T) {
	ask := func(systems int) string {
		t.Helper()
		h := newFullMCP()
		h.reads.Threats = threatOfSystems{systems: systems}
		h.reads.Scope = wholeScope{}
		out, err := h.toolGetThreat(context.Background(), wtTenant, json.RawMessage(`{"threat_id":"`+wtFinding+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		say, _ := out.(map[string]any)[fieldSay].(string)
		return say
	}
	if got, want := ask(310), "25 of 310 systems. The rest: search_assets with this CVE."; got != want {
		t.Errorf("say %q, want %q", got, want)
	}
	if got := ask(25); got != "" {
		t.Errorf("say %q with nothing left out", got)
	}
}
