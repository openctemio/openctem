package handler

// The MCP list tools: list_findings takes the findings list's filters
// through the list's own parser, every list tool pages the same way (page,
// limit, total, next_page), and the exposure chains say what a length 0
// chain is.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// toolPayload calls a tool and returns its decoded payload, or the error
// text when the tool refused.
func toolPayload(t *testing.T, h *MCPHandler, tool, args string) (map[string]any, string) {
	t.Helper()
	resp := doRPCAs(t, h, middleware.AuthProviderAPIKey, false, allReadScopes,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`)
	var r struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resp.Result, &r); err != nil || len(r.Content) == 0 {
		t.Fatalf("result: %s", resp.Result)
	}
	if r.IsError {
		return nil, r.Content[0].Text
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(r.Content[0].Text), &out); err != nil {
		t.Fatalf("payload: %v", err)
	}
	return out, ""
}

// specLeaves flattens a parsed spec into field -> rendered value list.
func specLeaves(s *filterspec.Spec) map[string]string {
	out := map[string]string{}
	var walk func(n *filterspec.Node)
	walk = func(n *filterspec.Node) {
		if n == nil {
			return
		}
		if n.Leaf != nil {
			vals := make([]string, 0, len(n.Leaf.Values))
			for _, v := range n.Leaf.Values {
				vals = append(vals, strings.TrimSpace(strings.Trim(jsonString(v), `"`)))
			}
			out[n.Leaf.Field+":"+string(n.Leaf.Op)] = strings.Join(vals, ",")
		}
		for _, c := range n.All {
			walk(c)
		}
		for _, c := range n.Any {
			walk(c)
		}
		walk(n.Not)
	}
	walk(s.Root)
	return out
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestMCP_ListFindingsFilters(t *testing.T) {
	fr := &fakeFindingReader{listTotal: 123}
	h := newTestMCP(fr)
	out, refused := toolPayload(t, h, "list_findings", `{"severity":"critical,high","kev":true,"min_epss":0.2,`+
		`"cve":"cve-2010-0738","priority_class":"p0","assignee":"me","sort":"-epss_score","page":2,"limit":50}`)
	if refused != "" {
		t.Fatalf("refused: %s", refused)
	}
	leaves := specLeaves(fr.gotListSpec)
	for k, want := range map[string]string{
		"severity:in": "critical,high", "is_in_kev:eq": "true", "epss_score:gte": "0.2",
		"cve_id:in": "CVE-2010-0738", "priority_class:in": "P0", "related_to:eq": "me",
	} {
		if leaves[k] != want {
			t.Errorf("filter %s = %q, want %q (all: %v)", k, leaves[k], want, leaves)
		}
	}
	if fr.gotListSpec.Page != 2 || fr.gotListSpec.PerPage != 50 || len(fr.gotListSpec.Sort) != 1 {
		t.Errorf("page %d per_page %d sort %v", fr.gotListSpec.Page, fr.gotListSpec.PerPage, fr.gotListSpec.Sort)
	}
	// 123 findings, page 2 of 50: there is a page 3.
	if out["total"] != float64(123) || out["next_page"] != float64(3) || out["has_more"] != true {
		t.Errorf("paging meta %v", out)
	}
	// The same caller as the other findings tools, with the AI TLP limit.
	if fr.gotListCaller.IsAdmin || !fr.gotListCaller.APIKey || fr.gotListCaller.PentestAIAllowTLP == nil {
		t.Errorf("caller %+v: want no admin bypass, own scope, AI TLP limit", fr.gotListCaller)
	}

	// The last page has no next page.
	if out, _ := toolPayload(t, h, "list_findings", `{"page":2,"limit":100}`); out["next_page"] != nil || out["has_more"] != false {
		t.Errorf("last page meta %v", out)
	}

	// The list's parser refuses what the console's list refuses, before any read.
	for _, bad := range []string{`{"sort":"secret_column"}`, `{"severity":"x' OR 1=1"}`, `{"created_after":"yesterday-ish"}`,
		`{"min_epss":3}`, `{"assignee":"not-a-uuid"}`, `{"priority_class":"P9"}`} {
		fr := &fakeFindingReader{}
		_, refused := toolPayload(t, newTestMCP(fr), "list_findings", bad)
		if refused == "" || fr.gotListSpec != nil {
			t.Errorf("args %s: want a refusal before any read, got %q", bad, refused)
		}
	}
	// A non-ASCII search goes through as text.
	fr = &fakeFindingReader{}
	if _, refused := toolPayload(t, newTestMCP(fr), "list_findings", `{"search":"tên miền ñ 漢字"}`); refused != "" || fr.gotListSpec.Q != "tên miền ñ 漢字" {
		t.Errorf("non-ASCII search: refused %q, q %q", refused, fr.gotListSpec.Q)
	}
}

// A sort the list does not have is answered with the ones it has, and the
// tool's schema names the same ones before the call.
func TestMCP_ListFindingsNamesItsSorts(t *testing.T) {
	choices := strings.Join(vulnerability.FindingFields.SortableFields(nil), ", ")
	if !strings.Contains(choices, "severity") {
		t.Fatalf("sortable fields: %q", choices)
	}
	_, refused := toolPayload(t, newTestMCP(&fakeFindingReader{}), "list_findings", `{"sort":"-secret_column"}`)
	if !strings.Contains(refused, "sort: not a sortable field; choose from "+choices) {
		t.Errorf("refusal %q does not name the choices", refused)
	}
	if strings.Contains(refused, "secret_column") {
		t.Errorf("refusal %q repeats what was sent", refused)
	}
	if !json.Valid([]byte(mcpFindingListSchema)) || !strings.Contains(mcpFindingListSchema, "fields: "+choices) {
		t.Error("the tool's schema does not name the fields to sort by")
	}
}

// A sort named after the filter or the row works: an AI application that asks
// for sla_status gets the most overdue open findings first, not a refusal.
func TestMCP_ListFindingsSortsByTheNamesItShows(t *testing.T) {
	for sent, want := range map[string]string{
		"-sla_status":      "open_sla_deadline",
		"sla_status":       "open_sla_deadline",
		"SLA, -cvss":       "open_sla_deadline,-cvss_score",
		"-epss":            "-epss_score",
		"-kev,last_seen":   "-is_in_kev,last_seen_at",
		"-severity":        "-severity",
		"":                 "",
		"-secret_column":   "-secret_column",
		"priority,created": "priority_class,created_at",
	} {
		if got := findingSortWords(sent); got != want {
			t.Errorf("sort %q = %q, want %q", sent, got, want)
		}
	}
	for _, own := range []string{"cvss", "epss", "kev", "priority", "first_seen", "last_seen", "created", "updated"} {
		if name := findingSortColumn(own); !slices.Contains(vulnerability.FindingFields.SortableFields(nil), name) {
			t.Errorf("%q leads to %q, which the list cannot sort by", own, name)
		}
	}
	fr := &fakeFindingReader{}
	_, refused := toolPayload(t, newTestMCP(fr), "list_findings", `{"severity":"critical","state":"open","sort":"-sla_status"}`)
	if refused != "" || len(fr.gotListSpec.Sort) == 0 || fr.gotListSpec.Sort[0].Field != "open_sla_deadline" || fr.gotListSpec.Sort[0].Desc {
		t.Errorf("refused %q, sort %v", refused, fr.gotListSpec)
	}
}

// A total that stopped counting is never handed over as if it were exact.
func TestMCP_ListFindingsCappedTotal(t *testing.T) {
	out, _ := toolPayload(t, newTestMCP(&fakeFindingReader{listTotal: 10000, listCapped: true}), "list_findings", `{}`)
	note, _ := out["total_note"].(string)
	if out["total"] != float64(10000) || out["total_capped"] != true || !strings.Contains(note, "more than 10,000") {
		t.Errorf("capped total: total %v, total_capped %v, note %q", out["total"], out["total_capped"], note)
	}
	out, _ = toolPayload(t, newTestMCP(&fakeFindingReader{listTotal: 10000}), "list_findings", `{}`)
	if out["total_capped"] != nil || out["total_note"] != nil {
		t.Errorf("an exact 10,000 is marked as capped: %v", out)
	}
}

func TestMCP_ListActiveCVEsPaging(t *testing.T) {
	fr := &fakeFindingReader{}
	out, refused := toolPayload(t, newTestMCP(fr), "list_active_cves", `{"page":3,"limit":10}`)
	if refused != "" {
		t.Fatal(refused)
	}
	if fr.gotCVEOpts.Page != 3 || fr.gotCVEOpts.PerPage != 10 || out["page"] != float64(3) {
		t.Errorf("opts %+v meta %v", fr.gotCVEOpts, out)
	}
	if fr.gotCVECaller.PentestAIAllowTLP == nil {
		t.Error("list_active_cves must carry the AI TLP limit")
	}
	if _, refused := toolPayload(t, newTestMCP(fr), "finding_stats", `{}`); refused != "" || fr.gotStatsCaller.PentestAIAllowTLP == nil {
		t.Errorf("finding_stats must carry the AI TLP limit (refused %q)", refused)
	}
}

type fakeGroups struct{ n int }

func (g fakeGroups) ListGroupsWork(context.Context, shared.ID, bool) ([]remediationdom.GroupWork, error) {
	out := make([]remediationdom.GroupWork, g.n)
	for i := range out {
		out[i].Group = remediationdom.Group{Key: "upgrade:npm:x:" + string(rune('a'+i%26)), FindingCount: g.n - i}
	}
	return out, nil
}

func (fakeGroups) GroupOwners(context.Context, shared.ID, []string, bool) (map[string][]remediationdom.GroupOwner, error) {
	return nil, nil
}

func TestMCP_ListRemediationGroupsPaging(t *testing.T) {
	h := NewMCPHandler(&fakeFindingReader{}, nil, nil, fakeGroups{n: 30}, nil, nil, nil, logger.NewNop())
	out, refused := toolPayload(t, h, "list_remediation_groups", `{"page":2,"limit":25}`)
	if refused != "" {
		t.Fatal(refused)
	}
	groups := out["untrusted_data"].(map[string]any)["groups"].([]any)
	if len(groups) != 5 || out["total"] != float64(30) || out["has_more"] != false {
		t.Errorf("page 2: %d groups, meta %v", len(groups), out)
	}
	out, _ = toolPayload(t, h, "list_remediation_groups", `{"page":9}`)
	if groups := out["untrusted_data"].(map[string]any)["groups"].([]any); len(groups) != 0 {
		t.Errorf("past the end: %d groups", len(groups))
	}
}

type fakeSurface struct{ res *attack.ExposureChainResult }

func (f fakeSurface) ExposureChainsForCaller(context.Context, shared.ID) (*attack.ExposureChainResult, error) {
	return f.res, nil
}

func TestMCP_ExposureChainsExplainLength(t *testing.T) {
	direct := attack.ExposureChain{EntryPointID: "a", TargetID: "a", Length: 0, Hops: []attack.ChainHop{{AssetID: "a"}}}
	hop := attack.ExposureChain{EntryPointID: "a", TargetID: "b", Length: 1, Hops: []attack.ChainHop{{AssetID: "a"}, {AssetID: "b"}}}
	for _, c := range []struct {
		name    string
		res     *attack.ExposureChainResult
		note    string
		multi   float64
		shownCh int
	}{
		{"no relationship data", &attack.ExposureChainResult{Chains: []attack.ExposureChain{direct}}, "No relationships between assets", 0, 1},
		{"relationships, no path", &attack.ExposureChainResult{Summary: attack.ExposureChainSummary{HasRelationshipData: true},
			Chains: []attack.ExposureChain{direct}}, "none links an entry point", 0, 1},
		{"a multi-hop path", &attack.ExposureChainResult{Summary: attack.ExposureChainSummary{HasRelationshipData: true},
			Chains: []attack.ExposureChain{direct, hop}}, "", 1, 2},
		{"nil result", nil, "No relationships", 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := NewMCPHandler(&fakeFindingReader{}, nil, fakeSurface{res: c.res}, nil, nil, nil, nil, logger.NewNop())
			out, refused := toolPayload(t, h, "get_exposure_chains", `{}`)
			if refused != "" {
				t.Fatal(refused)
			}
			note, _ := out["relationship_note"].(string)
			if (c.note == "") != (note == "") || !strings.Contains(note, c.note) {
				t.Errorf("relationship_note %q, want %q", note, c.note)
			}
			// Chains are presented as possible paths, never as proven ones.
			if pn, _ := out["proof_note"].(string); !strings.Contains(pn, "possible path, not a proven one") {
				t.Errorf("proof_note %q", pn)
			}
			sum := out["summary"].(map[string]any)
			if sum["multi_hop_chains_shown"] != c.multi {
				t.Errorf("summary %v", sum)
			}
			if chains := out["untrusted_data"].(map[string]any)["chains"].([]any); len(chains) != c.shownCh {
				t.Errorf("%d chains", len(chains))
			}
		})
	}
}

// The exposure chain tool describes its chains as possible paths, never as
// confirmed ones, so an AI agent reading it keeps the wording honest.
func TestMCPExposureChains_DescribedAsPossible(t *testing.T) {
	h := NewMCPHandler(&fakeFindingReader{}, nil, fakeSurface{}, nil, nil, nil, nil, logger.NewNop())
	for _, tool := range h.buildTools() {
		if tool.Name != "get_exposure_chains" {
			continue
		}
		if !strings.Contains(tool.Description, "possible") || !strings.Contains(tool.Description, "NOT proven") {
			t.Fatalf("description does not say the chains are possible, not proven: %s", tool.Description)
		}
		return
	}
	t.Fatal("get_exposure_chains not registered")
}

// The exposure chains tool needs attack_surface:paths:read: a key that may
// read assets but not attack paths does not see it and is refused when it
// calls it anyway.
func TestMCP_ExposureChainsNeedPathsRead(t *testing.T) {
	h := NewMCPHandler(&fakeFindingReader{}, nil, fakeSurface{}, nil, nil, nil, nil, logger.NewNop())
	h.ListEveryTool()
	assetsOnly := []string{"findings:read", "assets:read"}
	resp := doRPCAs(t, h, middleware.AuthProviderAPIKey, false, assetsOnly,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if strings.Contains(string(resp.Result), `"get_exposure_chains"`) {
		t.Error("get_exposure_chains listed for a key without attack_surface:paths:read")
	}
	resp = doRPCAs(t, h, middleware.AuthProviderAPIKey, false, assetsOnly,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_exposure_chains","arguments":{}}}`)
	msg := string(resp.Result)
	if resp.Error != nil {
		msg += resp.Error.Message
	}
	if !strings.Contains(msg, "attack_surface:paths:read") {
		t.Errorf("call without the permission was not refused for it: %s", msg)
	}
}
