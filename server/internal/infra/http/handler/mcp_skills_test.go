package handler

// The skills of the top-level skills/ folder against the tool registry and
// against the strictest common subset of what AI clients accept
// (docs/specs/agent-skills.md). The checks return their problems, so the
// same code is proven on deliberate mistakes.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	covdom "github.com/openctemio/openctem/server/pkg/domain/coverage"
)

// skillsRoot is the package folder, from this directory.
const skillsRoot = "../../../../../skills"

const skillFile = "SKILL.md"

// skillSource is one skill: its folder name and its files by path inside it.
type skillSource struct {
	dir   string
	files map[string]string
}

type skillHeader struct {
	Name          string            `yaml:"name"`
	Description   string            `yaml:"description"`
	License       string            `yaml:"license"`
	Compatibility string            `yaml:"compatibility"`
	Metadata      map[string]string `yaml:"metadata"`
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatalf("read %s: %v", root, err)
	}
	return out
}

func loadSkills(t *testing.T) []skillSource {
	t.Helper()
	byDir := map[string]map[string]string{}
	for p, text := range readTree(t, filepath.Join(skillsRoot, "skills")) {
		dir, rest, ok := strings.Cut(p, "/")
		if !ok {
			t.Errorf("skills/skills/%s is not inside the folder of a skill", p)
			continue
		}
		if byDir[dir] == nil {
			byDir[dir] = map[string]string{}
		}
		byDir[dir][rest] = text
	}
	var out []skillSource
	for _, dir := range slices.Sorted(maps.Keys(byDir)) {
		out = append(out, skillSource{dir: dir, files: byDir[dir]})
	}
	if len(out) < 2 {
		t.Fatalf("found %d skills; the folder moved?", len(out))
	}
	return out
}

// split returns the header and the body of SKILL.md.
func (s skillSource) split() (head, body string, ok bool) {
	rest, ok := strings.CutPrefix(s.files[skillFile], "---\n")
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, "\n---\n")
}

func (s skillSource) header() (skillHeader, error) {
	var h skillHeader
	head, _, ok := s.split()
	if !ok {
		return h, fmt.Errorf("no header between two --- lines")
	}
	dec := yaml.NewDecoder(strings.NewReader(head))
	dec.KnownFields(true)
	return h, dec.Decode(&h)
}

var (
	skillNameRE        = regexp.MustCompile(`^openctem(-[a-z0-9]+)+$`)
	skillVersionRE     = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	skillPlaceholderRE = regexp.MustCompile("\\$[0-9A-Z{]|\\{\\{|!`")
	skillLinkRE        = regexp.MustCompile(`\]\(([^)]*)\)`)
	skillReferenceRE   = regexp.MustCompile(`^references/[a-z0-9-]+\.md$`)
	skillFenceRE       = regexp.MustCompile("(?m)^```(.*)$")
)

// checkSkillFormat reports what breaks the common subset.
func checkSkillFormat(s skillSource) []string {
	var problems []string
	bad := func(format string, args ...any) {
		problems = append(problems, s.dir+": "+fmt.Sprintf(format, args...))
	}
	h, err := s.header()
	if err != nil {
		bad("header: %v", err)
		return problems
	}
	if h.Name != s.dir {
		bad("name %q differs from the folder", h.Name)
	}
	if !skillNameRE.MatchString(h.Name) || len(h.Name) > 64 {
		bad("name %q: openctem- and then a-z, 0-9, single hyphens, at most 64", h.Name)
	}
	for _, word := range []string{"claude", "anthropic"} {
		if strings.Contains(h.Name, word) {
			bad("name holds the reserved word %s", word)
		}
	}
	first, _, _ := strings.Cut(h.Description, ". ")
	switch {
	case h.Description == "" || len(h.Description) > 1024:
		bad("description has %d characters, allowed are 1 to 1024", len(h.Description))
	case len(first) > 200:
		bad("description: the first sentence says the job in at most 200 characters")
	case strings.ContainsAny(h.Description, "<>"):
		bad("description holds < or >")
	}
	if h.License != "Apache-2.0" {
		bad("license is %q", h.License)
	}
	if h.Compatibility == "" || len(h.Compatibility) > 500 {
		bad("compatibility has %d characters, allowed are 1 to 500", len(h.Compatibility))
	}
	for _, key := range []string{"version", "openctem-min-version"} {
		if !skillVersionRE.MatchString(h.Metadata[key]) {
			bad("metadata %s %q is not x.y.z", key, h.Metadata[key])
		}
	}
	// About 5,000 tokens at 3.5 characters each.
	if text := s.files[skillFile]; strings.Count(text, "\n") >= 500 || len(text) > 17500 {
		bad("%s is too long: under 500 lines and 17500 characters", skillFile)
	}
	for name, text := range s.files {
		if name != skillFile && !skillReferenceRE.MatchString(name) {
			bad("file %s: only %s and references/*.md", name, skillFile)
		}
		for i, r := range text {
			if r > 126 || r < 32 && r != '\n' {
				bad("%s: character %q at byte %d is not plain ASCII", name, r, i)
				break
			}
		}
		if m := skillPlaceholderRE.FindString(text); m != "" {
			bad("%s: %q is a placeholder or a command in some clients", name, m)
		}
		for i, m := range skillFenceRE.FindAllStringSubmatch(text, -1) {
			if i%2 == 0 && m[1] != "json" {
				bad("%s: a code block of kind %q; only json, there is nothing to run", name, m[1])
			}
		}
		for _, m := range skillLinkRE.FindAllStringSubmatch(text, -1) {
			if name != skillFile {
				bad("%s: link %s; references link nowhere", name, m[1])
			} else if _, ok := s.files[m[1]]; !ok || !skillReferenceRE.MatchString(m[1]) {
				bad("link %s does not name a file in references/", m[1])
			}
		}
	}
	return problems
}

// --- the tools ---------------------------------------------------------------

// skillToolServer is a server with every tool of the registry.
func skillToolServer() *MCPHandler {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	h.SetWriteTools(&fakeConfirmer{approved: map[string]string{}}, &fakeCommenter{})
	h.SetProposalTools(&fakeApprovalRequester{}, "https://openctem.example")
	h.SetPentestDraftTool(&fakeDrafter{}, "https://openctem.example")
	h.SetAssetContext(&fakeAssetCtx{}, "https://openctem.example")
	h.tools = append(h.tools, h.buildScopeTool())
	return h
}

// skillResultSources are the files that name the fields of the tools' results.
var skillResultSources = []string{
	"mcp_*.go",
	"../../../app/finding/priority_explanation.go",
	"../../../../pkg/domain/coverage/policy.go",
	"../../../../pkg/domain/vulnerability/cve_exposure_list.go",
}

var skillFieldRE = regexp.MustCompile(`json:"([a-z_]+)[,"]|(?:meta|out)\["([a-z_]+)"\]|"(untrusted_data|findings|assets|cves|campaigns)"|(?:mcpErr|Reason)[A-Za-z]+ += "([a-z_]+)"`)

// skillResultWords are the result fields and error codes the server knows.
func skillResultWords(t *testing.T) map[string]bool {
	t.Helper()
	words := map[string]bool{}
	for _, pattern := range skillResultSources {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatalf("no file %s", pattern)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range skillFieldRE.FindAllStringSubmatch(string(b), -1) {
				words[m[1]+m[2]+m[3]+m[4]] = true
			}
		}
	}
	return words
}

var (
	skillJSONRE  = regexp.MustCompile("(?s)```json\n(.*?)\n```")
	skillSpanRE  = regexp.MustCompile("`([^`\n]+)`")
	skillWordRE  = regexp.MustCompile(`^[a-z]+(_[a-z]+)+$`)
	skillStateRE = regexp.MustCompile(`^(openctem:|mcp__openctem__)([a-z_]+)$`)
)

// checkSkillTools reports what the skill names and the server does not have.
func checkSkillTools(h *MCPHandler, results map[string]bool, s skillSource) []string {
	var problems []string
	bad := func(format string, args ...any) {
		problems = append(problems, s.dir+": "+fmt.Sprintf(format, args...))
	}
	head, err := s.header()
	if err != nil {
		bad("header: %v", err)
		return problems
	}
	tools := map[string]*mcpTool{}
	for i := range h.tools {
		tools[h.tools[i].Name] = &h.tools[i]
	}
	_, body, _ := s.split()
	named := strings.Fields(head.Metadata["openctem-tools"])
	if len(named) == 0 {
		bad("metadata openctem-tools names no tool")
	}
	words := map[string]bool{}
	for _, name := range named {
		tool := tools[name]
		if tool == nil {
			bad("metadata names the tool %s, which does not exist", name)
			continue
		}
		if tool.Write || tool.Propose {
			bad("tool %s changes data; this skill says that it reads only", name)
		}
		if !strings.Contains(body, "`"+name+"`") && !strings.Contains(body, `{"tool": "`+name+`"`) {
			bad("metadata names the tool %s, the text does not", name)
		}
		args, _ := toolArguments(tool.InputSchema)
		for _, a := range args {
			words[a] = true
		}
	}
	if !strings.Contains(head.Compatibility, "Reads only") {
		bad("compatibility does not say \"Reads only\"")
	}
	for _, name := range strings.Fields(head.Metadata["openctem-optional-tools"]) {
		if !slices.Contains(named, name) {
			bad("optional tool %s is not in openctem-tools", name)
		}
	}

	// Every call, and every "add this argument" beside it, runs through the
	// tool's own argument checks.
	call := func(name string, args map[string]any) {
		tool := tools[name]
		if tool == nil || !slices.Contains(named, name) {
			bad("a call of %s, which openctem-tools does not name", name)
			return
		}
		raw, _ := json.Marshal(args)
		if _, terr := h.callTool(skillCallContext(), wtTenant, tool, raw); terr != nil && terr.Code == mcpErrInvalidArgument {
			bad("call %s %s: %s", name, raw, terr.Message)
		}
	}
	type block struct {
		Tool      string         `json:"tool"`
		Arguments map[string]any `json:"arguments"`
	}
	var last block
	pos := 0
	inline := func(text string) {
		for _, m := range skillSpanRE.FindAllStringSubmatch(text, -1) {
			span := m[1]
			if strings.HasPrefix(span, `"`) && strings.Contains(span, `":`) {
				add := map[string]any{}
				if err := json.Unmarshal([]byte("{"+span+"}"), &add); err != nil {
					bad("`%s` is not an argument", span)
					continue
				}
				args := maps.Clone(last.Arguments)
				maps.Copy(args, add)
				call(last.Tool, args)
				continue
			}
			if p := skillStateRE.FindStringSubmatch(span); p != nil {
				span = p[2]
				if tools[span] == nil {
					bad("`%s` names no tool", m[1])
				}
				continue
			}
			if !skillWordRE.MatchString(span) || words[span] || results[span] {
				continue
			}
			if tools[span] == nil {
				bad("`%s` is no tool, argument, result field or error code", span)
			} else if !slices.Contains(named, span) {
				bad("the text names the tool %s, openctem-tools does not", span)
			}
		}
	}
	for _, m := range skillJSONRE.FindAllStringSubmatchIndex(body, -1) {
		inline(body[pos:m[0]])
		pos = m[1]
		last = block{}
		dec := json.NewDecoder(strings.NewReader(body[m[2]:m[3]]))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&last); err != nil || last.Arguments == nil {
			bad("a json block is not {\"tool\", \"arguments\"}: %s", body[m[2]:m[3]])
			continue
		}
		call(last.Tool, last.Arguments)
	}
	inline(body[pos:])
	return problems
}

func skillCallContext() context.Context {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, wtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	return context.WithValue(ctx, middleware.PermissionsKey, allToolPerms(skillToolServer()))
}

func TestSkillsKeepTheCommonSubset(t *testing.T) {
	for _, s := range loadSkills(t) {
		for _, p := range checkSkillFormat(s) {
			t.Error(p)
		}
	}
}

func TestSkillsMatchTools(t *testing.T) {
	h, results := skillToolServer(), skillResultWords(t)
	for _, s := range loadSkills(t) {
		for _, p := range checkSkillTools(h, results, s) {
			t.Error(p)
		}
	}
}

// skillRows are the row types of the tools the skills read, with the fields the
// skills tell an application to use. A word of a skill can also be an argument
// of the same name, so TestSkillsMatchTools alone does not see that a field of
// the answer got another name.
var skillRows = []struct {
	tool   string
	row    any
	fields []string
}{
	{toolNameListFindings, mcpFindingDTO{}, []string{"id", "display_title", "status", "kev", "priority_class", "sla_status", "asset_out_of_scope"}},
	{"explain_finding_priority", finding.PriorityExplanation{}, []string{"reason", "factors", "stale"}},
	{"list_active_cves", mcpCVERow{}, []string{"cve_id", "has_fix", "fixed_versions", "remediations", "exploit_maturity", "internet_facing_assets", "past_sla"}},
	{toolNameGetAsset, covdom.Entry{}, []string{"last_success_at", "gap", "reason"}},
	{"my_work", mcpCampaignSummaryDTO{}, []string{"next_action"}},
}

func rowFieldNames(t reflect.Type, out map[string]bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			rowFieldNames(f.Type, out)
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		out[name] = true
	}
}

func TestSkillsReadFieldsThatExist(t *testing.T) {
	var text strings.Builder
	for _, s := range loadSkills(t) {
		text.WriteString(s.files[skillFile])
	}
	for _, r := range skillRows {
		names := map[string]bool{}
		rowFieldNames(reflect.TypeOf(r.row), names)
		for _, f := range r.fields {
			if !names[f] {
				t.Errorf("a skill reads %s of %s, whose rows have no such field", f, r.tool)
			}
			if !strings.Contains(text.String(), "`"+f+"`") {
				t.Errorf("no skill reads %s of %s any more; take it out of skillRows", f, r.tool)
			}
		}
	}
}

// mutateSkill is the my-work skill with one text of SKILL.md replaced.
func mutateSkill(t *testing.T, old, repl string) skillSource {
	t.Helper()
	for _, s := range loadSkills(t) {
		if s.dir != "openctem-my-work-today" {
			continue
		}
		text := s.files[skillFile]
		if !strings.Contains(text, old) {
			t.Fatalf("the skill no longer holds %q", old)
		}
		s.files[skillFile] = strings.Replace(text, old, repl, 1)
		return s
	}
	t.Fatal("no openctem-my-work-today")
	return skillSource{}
}

func wantProblem(t *testing.T, name string, problems []string, want string) {
	t.Helper()
	if !strings.Contains(strings.Join(problems, "\n"), want) {
		t.Errorf("%s: problems %q, want one with %q", name, problems, want)
	}
}

func TestSkillFormatCheck_FindsEachMistake(t *testing.T) {
	const name = "name: openctem-my-work-today\n"
	for label, c := range map[string]struct{ old, repl, want string }{
		"another name":        {name, "name: openctem-my-work\n", "differs from the folder"},
		"upper case":          {name, "name: openctem-My-work\n", "single hyphens"},
		"double hyphen":       {name, "name: openctem--work\n", "single hyphens"},
		"unknown field":       {name, name + "allowed-tools: list_findings\n", "allowed-tools"},
		"double field":        {name, name + name, "already defined"},
		"field in upper case": {"license:", "License:", "License"},
		"number in metadata":  {"metadata:\n", "metadata:\n  tags: [a]\n", "header"},
		"angle bracket":       {"description: Lists", "description: Lists <b>", "< or >"},
		"long first sentence": {"description: Lists", "description: " + strings.Repeat("Lists ", 40), "first sentence"},
		"long description":    {"description: Lists", "description: " + strings.Repeat("Lists. ", 160), "allowed are 1 to 1024"},
		"another license":     {"license: Apache-2.0", "license: MIT", "license is"},
		"no version":          {`version: "1.0.0"`, `version: "one"`, "is not x.y.z"},
		"not ASCII":           {"# What needs me today", "# What needs me today \u2026", "plain ASCII"},
		"placeholder":         {"# What needs me today", "# What needs $1 today", "placeholder"},
		"a command":           {"```json", "```bash", "nothing to run"},
		"link out":            {"(references/answer-example.md)", "(../../README.md)", "does not name a file"},
		"link to the web":     {"(references/answer-example.md)", "(https://example.com/x.md)", "does not name a file"},
		"too long":            {"# What needs me today", strings.Repeat("a\n", 500), "too long"},
	} {
		wantProblem(t, label, checkSkillFormat(mutateSkill(t, c.old, c.repl)), c.want)
	}
	s := mutateSkill(t, name, name)
	s.files["scripts/run.sh"] = "echo\n"
	wantProblem(t, "a script", checkSkillFormat(s), "only SKILL.md and references")
}

func TestSkillToolCheck_FindsEachMistake(t *testing.T) {
	h, results := skillToolServer(), skillResultWords(t)
	for label, c := range map[string]struct{ old, repl, want string }{
		"unknown tool called":     {`{"tool": "my_work"`, `{"tool": "my_tasks"`, "a call of my_tasks"},
		"unknown argument":        {`"assignee": "me"`, `"owner": "me"`, `unknown argument \"owner\"`},
		"refused value":           {`"state": "open"`, `"state": "opened"`, "invalid filter"},
		"refused value in a row":  {`"overdue,exceeded"`, `"overdue,late"`, "invalid filter"},
		"tool that is none":       {"`my_work` is missing", "`my_tasks` is missing", "`my_tasks` is no tool"},
		"field that is none":      {"`next_action`", "`next_step`", "`next_step` is no tool"},
		"prefixed tool":           {"mcp__openctem__list_findings", "mcp__openctem__findings", "names no tool"},
		"metadata, unknown tool":  {`openctem-tools: "list_findings`, `openctem-tools: "all_findings`, "all_findings, which does not exist"},
		"metadata, tool left out": {`openctem-tools: "list_findings `, `openctem-tools: "`, "openctem-tools does not"},
		"optional, not listed":    {`openctem-optional-tools: "my_work"`, `openctem-optional-tools: "get_asset"`, "is not in openctem-tools"},
		"a tool that writes":      {`openctem-tools: "list_findings`, `openctem-tools: "add_finding_comment list_findings`, "changes data"},
	} {
		got := checkSkillTools(h, results, mutateSkill(t, c.old, c.repl))
		wantProblem(t, label, got, strings.ReplaceAll(c.want, `\"`, `"`))
	}
}

// An empty list proves nothing: "not affected" appears in the skill only
// where it is forbidden.
func TestCheckCVESkill_NeverSaysNotAffected(t *testing.T) {
	found := false
	for _, s := range loadSkills(t) {
		if s.dir != "openctem-check-cve" {
			continue
		}
		for name, text := range s.files {
			for _, line := range strings.Split(text, "\n") {
				low := strings.ToLower(line)
				for _, claim := range []string{"not affected", "unaffected", "you are safe", "not vulnerable"} {
					if !strings.Contains(low, claim) {
						continue
					}
					if !strings.Contains(low, "never") {
						t.Errorf("%s: %q", name, line)
					}
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("openctem-check-cve does not forbid the words \"not affected\"")
	}
}

// --- the package -------------------------------------------------------------

type skillsManifest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	License string `json:"license"`
	Skills  []struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		MinVersion string `json:"openctem_min_version"`
	} `json:"skills"`
	Files map[string]string `json:"files"`
}

// checkSkillsReadme: every application has its own steps to install, update and
// remove; no command holds a key or runs a script from the internet.
func checkSkillsReadme(t *testing.T, readme string) {
	t.Helper()
	_, install, _ := strings.Cut(readme, "\n## Install\n")
	install, _, _ = strings.Cut(install, "\n## ")
	sections := strings.Split(install, "\n### ")
	for _, want := range []string{"Claude Code", "Claude on the web and desktop", "Codex", "Cursor", "VS Code and Copilot CLI",
		"Gemini CLI", "OpenCode", "Kiro", "goose", "Another application that reads the open format"} {
		i := slices.IndexFunc(sections, func(s string) bool { return strings.HasPrefix(s, want+"\n") })
		if i < 0 {
			t.Errorf("README.md has no steps for %s", want)
			continue
		}
		for _, part := range []string{"openctem.example.com/api/v1/mcp", "Update", "emove"} {
			if !strings.Contains(sections[i], part) {
				t.Errorf("README.md, %s: no %q", want, part)
			}
		}
	}
	for _, bad := range []string{"Bearer", "octc_", "oct_", "| sh", "| bash", "--header", "curl"} {
		if strings.Contains(readme, bad) {
			t.Errorf("README.md holds %q", bad)
		}
	}
}

// The folder stands alone: complete checksums, plugin files that agree with
// the manifest, no link that leaves it, its own license.
func TestSkillsPackage(t *testing.T) {
	const again = "run python3 scripts/skills_manifest.py"
	files := readTree(t, skillsRoot)
	var m skillsManifest
	if err := json.Unmarshal([]byte(files["manifest.json"]), &m); err != nil {
		t.Fatalf("manifest.json: %v", err)
	}
	for name, text := range files {
		if name == "manifest.json" {
			continue
		}
		sum := sha256.Sum256([]byte(text))
		if m.Files[name] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: checksum in manifest.json is missing or old; %s", name, again)
		}
	}
	if len(m.Files) != len(files)-1 {
		t.Errorf("manifest.json lists %d files, the folder has %d; %s", len(m.Files), len(files)-1, again)
	}
	skills := loadSkills(t)
	if len(m.Skills) != len(skills) {
		t.Fatalf("manifest.json lists %d skills, there are %d; %s", len(m.Skills), len(skills), again)
	}
	for i, s := range skills {
		h, err := s.header()
		if err != nil {
			t.Fatal(err)
		}
		if m.Skills[i].Name != h.Name || m.Skills[i].Version != h.Metadata["version"] || m.Skills[i].MinVersion != h.Metadata["openctem-min-version"] {
			t.Errorf("manifest.json has %+v for %s; %s", m.Skills[i], h.Name, again)
		}
		if !strings.Contains(files["README.md"], "`"+h.Name+"`") {
			t.Errorf("README.md does not name %s", h.Name)
		}
	}
	for _, name := range []string{"plugin.json", ".claude-plugin/plugin.json"} {
		var p struct{ Name, Version, License string }
		if err := json.Unmarshal([]byte(files[name]), &p); err != nil || p.Name != m.Name || p.Version != m.Version || p.License != m.License {
			t.Errorf("%s says %+v (%v); %s", name, p, err, again)
		}
	}
	checkSkillsReadme(t, files["README.md"])
	for name, text := range files {
		if !strings.HasSuffix(name, ".md") {
			continue
		}
		for _, l := range skillLinkRE.FindAllStringSubmatch(text, -1) {
			target, _, _ := strings.Cut(l[1], "#")
			if target == "" || strings.HasPrefix(target, "https://") {
				continue
			}
			if _, ok := files[path.Join(path.Dir(name), target)]; !ok {
				t.Errorf("%s links %s, which a copy of the folder does not have", name, l[1])
			}
		}
	}
	if m.License != "Apache-2.0" || !strings.Contains(files["LICENSE"], "Apache License") || !strings.Contains(files["LICENSE"], "Version 2.0, January 2004") {
		t.Error("skills/LICENSE is not Apache-2.0")
	}
	for _, doc := range []string{"README.md", "CONTRIBUTING.md"} {
		b, err := os.ReadFile(filepath.Join(skillsRoot, "..", doc))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte("(skills/LICENSE)")) {
			t.Errorf("%s does not say that skills/ has its own license", doc)
		}
	}
}
