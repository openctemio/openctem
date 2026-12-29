package handler

// finding_stats answers "how many high findings are open": every split by
// severity says whether it counts open findings or all states, and each adds
// up to the figure it belongs to.

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type statsAnswer struct {
	Total          int64            `json:"total"`
	Open           int64            `json:"open"`
	OpenBySeverity map[string]int64 `json:"open_by_severity"`
	AllBySeverity  map[string]int64 `json:"by_severity_all_states"`
	ByStatus       map[string]int64 `json:"by_status"`
	LeftOut        map[string]int64 `json:"left_out"`
}

func TestFindingStats_OpenCountsBySeverity_DB(t *testing.T) {
	fx := newAssistantParityFixture(t)
	const read = "findings:read"

	// The fixture has one open high finding on asset A (the member's scope),
	// one on asset B and one in another organization. Add on asset A open,
	// resolved, false positive, accepted and informational ones.
	var assetA string
	if err := fx.raw.QueryRowContext(context.Background(),
		`SELECT asset_id FROM findings WHERE tenant_id = $1 AND id = $2`, fx.tenant, fx.inScope).Scan(&assetA); err != nil {
		t.Fatalf("asset of the fixture finding: %v", err)
	}
	for _, f := range []struct{ severity, status string }{
		{"critical", "resolved"},
		{"high", "new"}, {"high", "confirmed"}, {"high", "resolved"}, {"high", "false_positive"},
		{"medium", "fix_applied"},
		{"low", "new"}, {"low", "accepted"}, {"low", "false_positive"},
		{"info", "new"}, {"none", "confirmed"}, {"info", "resolved"},
	} {
		id := shared.NewID().String()
		if _, err := fx.raw.ExecContext(context.Background(),
			`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
			 VALUES ($1, $2, $3, 'sast', 'asp', 'seeded', $4, $5, $6)`,
			id, fx.tenant, assetA, f.severity, f.status, "stats-"+id); err != nil {
			t.Fatalf("seed %s %s: %v", f.severity, f.status, err)
		}
	}

	bySeverity := func(critical, high, medium, low, info int64) map[string]int64 {
		return map[string]int64{"critical": critical, "high": high, "medium": medium, "low": low, "info": info}
	}
	check := func(t *testing.T, body []byte, wantTotal, wantOpen int64, wantOpenSev, wantAllSev map[string]int64) statsAnswer {
		t.Helper()
		var got statsAnswer
		var raw map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("answer %s: %v", body, err)
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("answer %s: %v", body, err)
		}
		if _, ok := raw["by_severity"]; ok {
			t.Errorf("by_severity does not say which states it counts: %s", body)
		}
		if got.Total != wantTotal || got.Open != wantOpen {
			t.Errorf("total/open = %d/%d, want %d/%d", got.Total, got.Open, wantTotal, wantOpen)
		}
		if !maps.Equal(got.OpenBySeverity, wantOpenSev) {
			t.Errorf("open_by_severity = %v, want %v", got.OpenBySeverity, wantOpenSev)
		}
		if !maps.Equal(got.AllBySeverity, wantAllSev) {
			t.Errorf("by_severity_all_states = %v, want %v", got.AllBySeverity, wantAllSev)
		}
		for name, c := range map[string]struct {
			counts map[string]int64
			want   int64
		}{
			"open_by_severity":       {got.OpenBySeverity, got.Open},
			"by_severity_all_states": {got.AllBySeverity, got.Total},
			"by_status":              {got.ByStatus, got.Total},
		} {
			var sum int64
			for _, n := range c.counts {
				sum += n
			}
			if sum != c.want {
				t.Errorf("%s adds up to %d, want %d", name, sum, c.want)
			}
		}
		return got
	}

	// A connected application (MCP): the findings list's filter as it is.
	t.Run("connected application", func(t *testing.T) {
		for _, c := range []struct {
			role            string
			total, open     int64
			openSev, allSev map[string]int64
		}{
			{"member", 13, 7, bySeverity(0, 3, 1, 1, 2), bySeverity(1, 5, 1, 3, 3)},
			{"admin", 14, 8, bySeverity(0, 4, 1, 1, 2), bySeverity(1, 6, 1, 3, 3)},
		} {
			t.Run(c.role, func(t *testing.T) {
				out, err := fx.mcp.toolFindingStats(fx.session(c.role, read), fx.tenant, nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := json.Marshal(out)
				if err != nil {
					t.Fatal(err)
				}
				check(t, body, c.total, c.open, c.openSev, c.allSev)
			})
		}
	})

	// The built-in chat: the Findings page's defaults, which leave the
	// informational findings out and say so in left_out.
	t.Run("assistant", func(t *testing.T) {
		for _, c := range []struct {
			role            string
			total, open     int64
			openSev, allSev map[string]int64
		}{
			{"member", 10, 5, bySeverity(0, 3, 1, 1, 0), bySeverity(1, 5, 1, 3, 0)},
			{"admin", 11, 6, bySeverity(0, 4, 1, 1, 0), bySeverity(1, 6, 1, 3, 0)},
		} {
			t.Run(c.role, func(t *testing.T) {
				// The tool set of the chat, as newPersonSession builds it.
				chat := fx.mcp.SessionTools(nil)
				chat.extra = fx.mcp.sessionFindingTools()
				res := chat.Call(fx.session(c.role, read), toolNameFindingStats, json.RawMessage(`{}`))
				if res.Failed() {
					t.Fatalf("tool refused: %+v", res)
				}
				got := check(t, []byte(res.Text), c.total, c.open, c.openSev, c.allSev)
				if got.LeftOut["informational"] != 2 {
					t.Errorf("left_out = %v, want 2 open informational", got.LeftOut)
				}
			})
		}
	})

	t.Run("both descriptions name the two splits", func(t *testing.T) {
		var seen int
		for _, tool := range append(fx.mcp.buildTools(), fx.mcp.sessionFindingTools()...) {
			if tool.Name != toolNameFindingStats {
				continue
			}
			seen++
			for _, field := range []string{"open_by_severity", "by_severity_all_states", "informational"} {
				if !strings.Contains(tool.Description, field) {
					t.Errorf("description does not name %s: %s", field, tool.Description)
				}
			}
		}
		if seen != 2 {
			t.Errorf("finding_stats descriptions = %d, want 2", seen)
		}
	})
}
