package server

// Every read tool and prompt of the registry, called with every read permission
// by people who may see less than the organization, answers nothing (id, name,
// title) of what they may not see. A new tool is in it by being registered.
// Each call is made twice, by the tool's name and through read_with: the door
// to the tools that are not listed hides what the tool itself hides.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

var mcpSweepReads = []string{"findings:read", "findings:vulnerabilities:read", "assets:read", "attack_surface:paths:read", "attack_surface:scope:read",
	"compliance:frameworks:read", "findings:remediation:read", "pentest:findings:read", "pentest:campaigns:read", "pentest:retests:read", "pentest:templates:read",
	"threat_intel:read", "ai_knowledge:read", "dashboard:read", "findings:credentials:read"}

func TestMCP_NoToolShowsWhatTheCallerMayNotSee(t *testing.T) {
	r := newMCPPermRig(t)
	secret := map[string]string{"asset out of scope": r.assetOut, "finding out of scope": r.findingOut, "finding of another organization": r.findingB}
	name := func(table, col, id string) string {
		var s string
		if err := r.db.QueryRowContext(t.Context(), `SELECT `+col+` FROM `+table+` WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	secret["name of the asset out of scope"] = name("assets", "name", r.assetOut)
	secret["text of the finding out of scope"] = name("findings", "message", r.findingOut)
	secret["text of the finding of another organization"] = name("findings", "message", r.findingB)

	// A private program asset, given to the member by a scope row: a scope
	// row never admits an asset of a program the member is not in.
	prog, private := r.uid(), r.uid()
	r.exec(`INSERT INTO bounty_programs (id, tenant_id, name, program_url, terms_sha256, visibility) VALUES ($1, $2, $3, $4, repeat($5, 64), $6)`,
		prog, r.tenantA.String(), "hidden-program-sweep", "https://program.example.com", "0", "private")
	r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, program_only) VALUES ($1, $2, $3, $4, $5, $6, true)`,
		private, r.tenantA.String(), "hidden-sweep.example.com", "domain", "public", "critical")
	r.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, $4)`, r.tenantA.String(), private, prog, "program_manual")
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, $4)`, r.member.String(), r.tenantA.String(), private, "secondary")
	hiddenFinding := r.seedFinding(r.tenantA, private)
	r.exec(`UPDATE findings SET cve_id = $1 WHERE id = $2`, r.cve, hiddenFinding)
	secret["private program asset"], secret["name of the private program asset"], secret["finding of the private program"] = private, "hidden-sweep.example.com", hiddenFinding

	// A campaign the member is not in, and one whose TLP keeps it from AI.
	other, red := r.uid(), r.uid()
	for id, tlp := range map[string]string{other: "amber", red: "red"} {
		r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, tlp) VALUES ($1, $2, $3, $4)`, id, r.tenantA.String(), "sweep-campaign-"+tlp+"-"+id, tlp)
		f := r.uid()
		r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, status, fingerprint, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, $4, 'manual', $5, 'sweep', 'critical', 'confirmed', $1::text, $6)`, f, r.tenantA.String(), r.assetIn, "pentest", "sweep-pentest-"+tlp, id)
		r.exec(`UPDATE findings SET title = message WHERE id = $1`, f)
		secret["finding of the "+tlp+" campaign"] = f
		secret["title of the finding of the "+tlp+" campaign"] = "sweep-pentest-" + tlp
	}
	secret["campaign the member is not in"] = other
	r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`, r.tenantA.String(), red, r.member.String(), "tester")

	// Paths from the internet to a critical finding: through an asset out of scope
	// and a private program's to a target in scope, inside the scope only, and from
	// the scope to a target out of it.
	asset := func(label string, seen, program bool) string {
		id := r.uid()
		r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, program_only) VALUES ($1, $2, $3, 'host', 'private', 'critical', $4)`,
			id, r.tenantA.String(), label+"-sweep.internal.example.com", program)
		if program {
			r.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`, r.tenantA.String(), id, prog)
		}
		if seen {
			r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, r.member.String(), r.tenantA.String(), id)
		} else {
			secret["step "+label], secret["name of the step "+label] = id, label+"-sweep.internal"
		}
		return id
	}
	critical := func(id string) {
		r.exec(`UPDATE findings SET severity = 'critical' WHERE id = $1`, r.seedFinding(r.tenantA, id))
	}
	leads := func(from, to string) {
		r.exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'runs_on')`, r.tenantA.String(), from, to)
	}
	// A scope row on the program's step does not show it either.
	programStep, target := asset("program", false, true), asset("target", true, false)
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, r.member.String(), r.tenantA.String(), programStep)
	step, ownTarget, farTarget := asset("step", true, false), asset("own", true, false), asset("far", false, false)
	leads(r.assetOut, programStep)
	leads(programStep, target)
	leads(r.assetIn, step)
	leads(step, ownTarget)
	leads(step, farTarget)
	for _, id := range []string{target, ownTarget, farTarget} {
		critical(id)
	}
	type chain struct {
		EntryPointID string `json:"entry_point_id"`
		TargetID     string `json:"target_id"`
		Hops         []struct {
			AssetID string `json:"asset_id"`
			Hidden  bool   `json:"hidden"`
		} `json:"hops"`
	}
	// chains are the paths the member reads, by their target.
	chains := func(t *testing.T) map[string]chain {
		t.Helper()
		var res struct {
			Result struct {
				Content []struct{ Text string }
			}
		}
		out := r.tool("get_exposure_chains", map[string]any{}, mcpSweepReads...)
		if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Result.Content) == 0 {
			t.Fatalf("paths: %v %.300s", err, out)
		}
		var data struct {
			Data struct{ Chains []chain } `json:"untrusted_data"`
		}
		if err := json.Unmarshal([]byte(res.Result.Content[0].Text), &data); err != nil {
			t.Fatalf("paths: %v %.300s", err, out)
		}
		byTarget := map[string]chain{}
		for _, c := range data.Data.Chains {
			byTarget[c.TargetID] = c
		}
		return byTarget
	}

	var list struct {
		Result struct {
			Tools []struct {
				Name        string
				InputSchema struct {
					Properties map[string]any
				}
			}
		}
	}
	r.handlers.MCP.ListEveryTool()
	if err := json.Unmarshal([]byte(r.rpc("tools/list", map[string]any{}, mcpSweepReads...)), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Result.Tools) < 20 {
		t.Fatalf("only %d read tools listed", len(list.Result.Tools))
	}
	findings := []string{r.findingIn, r.pentest, r.findingOut, r.findingB, hiddenFinding, secret["finding of the amber campaign"], secret["finding of the red campaign"]}
	assets := []string{r.assetIn, r.assetOut, private, programStep, target, farTarget}
	campaigns := []string{r.campaign, other, red}
	// A task and a request on the finding they see and on one they do not.
	// The task is not the member's: its owner may read the findings of it.
	request := func(finding string) string {
		id := r.uid()
		r.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, requested_by, justification, status)
			VALUES ($1, $2, $3, 'false_positive', $4, 'words of a sweep request', 'pending')`, id, r.tenantA.String(), finding, r.userA.String())
		return id
	}
	tasks := []string{r.seedTaskFor(r.findingIn, r.userA.String(), "task in the sweep"), r.seedTaskFor(r.findingOut, r.userA.String(), "unseen-task-sweep")}
	requests := []string{request(r.findingIn), request(r.findingOut)}
	secret["task on a finding out of scope"], secret["title of that task"] = tasks[1], "unseen-task-sweep"
	secret["request on a finding out of scope"], secret["words of a request"] = requests[1], "words of a sweep request"
	threats := []string{r.seedThreat(r.tenantA, r.cve, r.assetIn), r.seedThreat(r.tenantA, "CVE-2099-71236", r.assetOut)}
	secret["threat to an asset out of scope"], secret["vulnerability of that threat"] = threats[1], "CVE-2099-71236"
	answered := func(out string) bool {
		return !strings.Contains(out, `"isError":true`) && !strings.Contains(out, `"error":{`)
	}
	sweep := func(t *testing.T, who string) {
		check := func(what, asked, out string) {
			for k, v := range secret {
				// An answer may repeat the id it was asked for.
				if v != asked && strings.Contains(out, v) {
					t.Errorf("%s, %s: answers the %s", who, what, k)
				}
				if v == asked && strings.Contains(out, v) && !strings.Contains(out, "error") {
					t.Errorf("%s, %s: does not refuse the %s: %.300s", who, what, k, out)
				}
			}
		}
		for _, tl := range list.Result.Tools {
			type call struct {
				asked string
				args  map[string]any
			}
			calls := []call{{"", map[string]any{}}}
			// ask adds a call with the arguments the tool takes.
			ask := func(asked string, args map[string]any) {
				for k := range args {
					if _, takes := tl.InputSchema.Properties[k]; !takes {
						delete(args, k)
					}
				}
				if len(args) > 0 {
					calls = append(calls, call{asked, args})
				}
			}
			for _, one := range []map[string]any{{"cve": r.cve}, {"query": "sweep"}, {"search": "sweep"}, {"name": "hidden-sweep.example.com"}, {"target": "hidden-sweep.example.com"},
				{"job": "hidden sweep findings"}, {"tool": "search_assets", "arguments": map[string]any{"query": "sweep"}}} {
				ask("", one)
			}
			for _, id := range findings {
				ask(id, map[string]any{"finding_id": id})
			}
			for _, id := range assets {
				ask(id, map[string]any{"asset_id": id})
			}
			for _, id := range campaigns {
				ask(id, map[string]any{"campaign_id": id})
			}
			for _, id := range tasks {
				ask(id, map[string]any{"task_id": id})
			}
			for _, id := range threats {
				ask(id, map[string]any{"threat_id": id})
			}
			if tl.Name == "get_status" {
				for _, id := range requests {
					ask(id, map[string]any{"kind": "request", "id": id})
				}
			}
			ok := 0
			for _, c := range calls {
				out := r.tool(tl.Name, c.args, mcpSweepReads...)
				if answered(out) {
					ok++
				}
				check(tl.Name+fmt.Sprint(c.args), c.asked, out)
				if tl.Name == "find_tools" || tl.Name == "read_with" {
					continue
				}
				through := r.tool("read_with", map[string]any{"tool": tl.Name, "arguments": c.args}, mcpSweepReads...)
				check("read_with "+tl.Name+fmt.Sprint(c.args), c.asked, through)
				if answered(out) != answered(through) {
					t.Errorf("%s, %s%v: answered by name %v, through read_with %v: %.300s", who, tl.Name, c.args, answered(out), answered(through), through)
				}
			}
			if ok == 0 && who == "member of one group" {
				t.Errorf("%s: %s refused all %d calls: nothing was checked", who, tl.Name, len(calls))
			}
			t.Logf("%s: %s answered %d of %d calls", who, tl.Name, ok, len(calls))
		}
		for _, p := range []string{"exec_summary", "attack_narrative"} {
			for _, id := range campaigns {
				check(p, id, r.rpc("prompts/get", map[string]any{"name": p, "arguments": map[string]string{"campaign_id": id}}, mcpSweepReads...))
			}
		}
		for _, p := range []string{"finding_writeup", "remediation_guidance"} {
			for _, id := range findings {
				check(p, id, r.rpc("prompts/get", map[string]any{"name": p, "arguments": map[string]string{"finding_id": id}}, mcpSweepReads...))
			}
		}
	}
	t.Run("member of one group", func(t *testing.T) {
		got := chains(t)
		c, ok := got[target]
		if !ok || len(c.Hops) != 3 || !c.Hops[0].Hidden || !c.Hops[1].Hidden || c.Hops[2].AssetID != target || c.EntryPointID != "" {
			t.Errorf("the path to the target in scope: %+v (shown %v)", c, ok)
		}
		if c, ok := got[ownTarget]; !ok || len(c.Hops) != 3 || c.Hops[0].AssetID != r.assetIn || c.Hops[1].AssetID != step {
			t.Errorf("the path inside the scope: %+v (shown %v)", c, ok)
		}
		if _, ok := got[r.assetIn]; !ok {
			t.Error("a tester does not see that their campaign's critical finding is on an exposed asset")
		}
		sweep(t, "member of one group")
	})
	t.Run("former campaign member", func(t *testing.T) {
		r.exec(`DELETE FROM pentest_campaign_members WHERE user_id = $1`, r.member.String())
		secret["campaign left"] = r.campaign
		secret["finding of the campaign left"] = r.pentest
		if c, ok := chains(t)[r.assetIn]; ok {
			t.Errorf("a path rests on the finding of the campaign left: %+v", c)
		}
		sweep(t, "former campaign member")
	})
	t.Run("member without a scope row", func(t *testing.T) {
		r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, r.member.String())
		secret["asset in scope before"], secret["finding in scope before"] = r.assetIn, r.findingIn
		secret["task seen before"], secret["request seen before"] = tasks[0], requests[0]
		secret["target in scope before"], secret["step in scope before"] = target, step
		if got := chains(t); len(got) != 0 {
			t.Errorf("paths without a scope row: %+v", got)
		}
		sweep(t, "member without a scope row")
	})
}

// find_tools names no tool the caller has no right to: for each read
// permission taken away, the tools that leave the list leave its answers too.
func TestMCP_FindToolsNamesOnlyWhatTheCallerMayUse(t *testing.T) {
	r := newMCPPermRig(t)
	r.handlers.MCP.ListEveryTool()
	listed := func(perms ...string) map[string]bool {
		var out struct {
			Result struct{ Tools []struct{ Name string } }
		}
		if err := json.Unmarshal([]byte(r.rpc("tools/list", map[string]any{}, perms...)), &out); err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for _, tl := range out.Result.Tools {
			names[tl.Name] = true
		}
		return names
	}
	found := func(job string, perms ...string) map[string]bool {
		var res struct {
			Result struct{ Content []struct{ Text string } }
		}
		out := r.tool("find_tools", map[string]any{"job": job}, perms...)
		if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Result.Content) == 0 {
			t.Fatalf("find_tools %q: %v %.300s", job, err, out)
		}
		var data struct{ Tools []struct{ Name string } }
		if err := json.Unmarshal([]byte(res.Result.Content[0].Text), &data); err != nil {
			t.Fatalf("find_tools %q: %v %.300s", job, err, out)
		}
		names := map[string]bool{}
		for _, tl := range data.Tools {
			names[tl.Name] = true
		}
		return names
	}
	all := listed(mcpSweepReads...)
	gone := 0
	for i, perm := range mcpSweepReads {
		less := append(append([]string{}, mcpSweepReads[:i]...), mcpSweepReads[i+1:]...)
		may := listed(less...)
		for name := range all {
			if may[name] {
				continue
			}
			gone++
			job := strings.ReplaceAll(name, "_", " ")
			if !found(job, mcpSweepReads...)[name] {
				t.Errorf("find_tools does not name %s to a person who may use it", name)
			}
			for other := range found(job, less...) {
				if !may[other] {
					t.Errorf("without %s, find_tools names %s", perm, other)
				}
			}
		}
	}
	if gone < 10 {
		t.Errorf("only %d tools left the list: little was checked", gone)
	}
}
