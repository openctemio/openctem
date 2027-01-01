package handler

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// Finding a tool instead of listing it (docs/specs/agent-tools.md). A tool in
// the list costs every conversation tokens, so the list holds the tools of a
// normal day. The others have Found set: find_tools brings them, and
// read_with or change_with runs them. Two runners, so an application still
// sees whether a call reads or changes. A runner grants nothing: the call
// becomes the call of the named tool before any check, and is audited as it.

const (
	toolFind       = "find_tools"
	toolReadWith   = "read_with"
	toolChangeWith = "change_with"

	maxToolsFound   = 5
	maxFindQuestion = 300
)

// buildFinderTools are the finder and its two runners.
func (h *MCPHandler) buildFinderTools() []mcpTool {
	runner := `{"type":"object","properties":{` +
		`"tool":{"type":"string","description":"the name find_tools gave"},` +
		`"arguments":{"type":"object","description":"the arguments of that tool, by its input_schema"}},"required":["tool"]}`
	notDirect := func(context.Context, string, json.RawMessage) (any, error) {
		return nil, toolInputError{"name a tool that find_tools gave"}
	}
	return []mcpTool{
		{
			Name: "find_tools",
			Description: "Find a tool that is not in this list: tasks, retests, reports, scope, pentest, compliance and more. " +
				"Describe the job in a few words, in English or Vietnamese. Use it before saying that something cannot be done.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"job":{"type":"string","description":"what the user wants, e.g. list my tasks"}},"required":["job"]}`),
			call:        h.toolFindTools,
		},
		{
			Name:        "read_with",
			Description: "Run a tool from find_tools that reads. Its answer is the answer of that tool.",
			InputSchema: json.RawMessage(runner),
			call:        notDirect,
		},
		{
			Name: "change_with",
			Description: "Run a tool from find_tools that changes something, when the user asked for it. It is done at once, unless the " +
				"user or their organization wants to be asked: then the answer says so and nothing has changed yet.",
			InputSchema: json.RawMessage(runner),
			Runner:      true,
			call:        notDirect,
		},
	}
}

// unwrapRunner turns a call of read_with or change_with into the call it
// stands for. Everything after it, the checks, the confirmation and the audit
// entry, is that tool's own.
func (h *MCPHandler) unwrapRunner(ctx context.Context, tenantID, name string, args json.RawMessage) (string, json.RawMessage, *mcpError) {
	if name != toolReadWith && name != toolChangeWith {
		return name, args, nil
	}
	bad := func(msg string) (string, json.RawMessage, *mcpError) {
		return name, args, &mcpError{Code: mcpErrInvalidArgument, Message: msg}
	}
	runner := h.toolNamed(name)
	if runner == nil {
		return bad("this tool is not available")
	}
	if _, _, err := strictArgs(runner, args); err != nil {
		//errmap:ok strictArgs names arguments in its own words, for the model that sent them
		return bad(err.Error())
	}
	var a struct {
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return bad(msgMalformedArgs)
	}
	t := h.toolNamed(a.Tool)
	if t == nil || isFinderTool(a.Tool) {
		return name, args, notRunnable()
	}
	if t.changesData() == (name == toolChangeWith) {
		return a.Tool, a.Arguments, nil
	}
	// Which runner it needs is said only where the connection may run it.
	if h.toolGate(ctx, tenantID, t) != nil || !h.offered(ctx, tenantID, t) {
		return name, args, notRunnable()
	}
	if t.changesData() {
		return bad(a.Tool + " changes something; run it with " + toolChangeWith)
	}
	return bad(a.Tool + " only reads; run it with " + toolReadWith)
}

// ListEveryTool puts the tools that find_tools brings in the tool list as
// well. The tests that look at every tool use it, so a tool that leaves the
// list never leaves their sight.
func (h *MCPHandler) ListEveryTool() { h.wholeList = true }

// notRunnable is the one answer of a runner for a name that does not exist
// and for a tool this connection may not run, so it tells nobody which.
func notRunnable() *mcpError {
	return &mcpError{Code: mcpErrPermissionDenied, Message: "this connection runs no tool of that name: it does not exist, a permission is missing, " +
		"or the organization has it off or keeps it from AI. find_tools names the ones it runs."}
}

func isFinderTool(name string) bool {
	return name == toolFind || name == toolReadWith || name == toolChangeWith
}

func (h *MCPHandler) toolNamed(name string) *mcpTool {
	for i := range h.tools {
		if h.tools[i].Name == name {
			return &h.tools[i]
		}
	}
	return nil
}

// offered reports whether the caller can use t now: the rule of the tool
// list, of the finder and of nothing else. A tool that is not offered is not
// hinted at.
func (h *MCPHandler) offered(ctx context.Context, tenantID string, t *mcpTool) bool {
	switch {
	case !t.permitted(ctx), !h.moduleEnabled(ctx, tenantID, t.Module, t.changesData()),
		(t.Propose || t.OwnConnection) && !proposeToolsUsable(ctx),
		(t.Write || t.Runner) && !h.writeToolsUsable(ctx):
		return false
	case t.changes():
		way := actWay(ctx, t, nil)
		return way != aiact.WayNever
	case t.Runner:
		return slices.ContainsFunc(h.tools, func(o mcpTool) bool { return o.changes() && !o.inList() && h.listed(ctx, tenantID, &o) })
	}
	return true
}

// askable reports whether the caller could use t, which changes something, if
// the person allowed this connection one more scope: everything else that
// offered asks for is there. Calling it then answers with that question. It
// keeps an application that was connected to read only from never learning that
// more is possible. A connection made with a code typed on another device has
// no browser to ask in, so it is told nothing new.
func (h *MCPHandler) askable(ctx context.Context, tenantID string, t *mcpTool) bool {
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil || p.Flow == mcpoauth.FlowDevice || !t.changes() || !h.moduleEnabled(ctx, tenantID, t.Module, true) ||
		t.Write && !h.writeToolsUsable(ctx) || len(h.scopesThatHelp(ctx, t)) == 0 {
		return false
	}
	way := actWay(ctx, t, nil)
	return way != aiact.WayNever
}

// listed reports whether the caller is shown t.
func (h *MCPHandler) listed(ctx context.Context, tenantID string, t *mcpTool) bool {
	return h.offered(ctx, tenantID, t) || h.askable(ctx, tenantID, t)
}

// describe is the text of a tool find_tools brings. The list keeps the plain
// text: its size is limited, and a call says the same.
func (h *MCPHandler) describe(ctx context.Context, tenantID string, t *mcpTool) string {
	if h.askable(ctx, tenantID, t) {
		return t.Description + " Not allowed for this connection yet: a call changes nothing and asks the user to allow it."
	}
	return t.Description
}

func (h *MCPHandler) toolFindTools(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a struct {
		Job string `json:"job"`
	}
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Job) > maxFindQuestion || len(words(a.Job)) == 0 {
		return nil, toolInputError{"job: say in a few words what the user wants"}
	}
	var can []*mcpTool
	for i := range h.tools {
		if t := &h.tools[i]; !isFinderTool(t.Name) && h.listed(ctx, tenantID, t) {
			can = append(can, t)
		}
	}
	if j := h.pageJobFor(a.Job); j != nil {
		page := h.consoleURL(j.path, tenantID)
		if page == "" {
			page = j.path
		}
		return mcpFoundTools{fieldState: j.state, fieldPage: page, detailFieldText: j.text, fieldTools: []map[string]any{}}, nil
	}
	found := rankTools(can, a.Job)
	out := make([]map[string]any, 0, maxToolsFound)
	for _, t := range found[:min(len(found), maxToolsFound)] {
		e := map[string]any{fieldName: t.Name, fieldDescription: h.describe(ctx, tenantID, t), "input_schema": t.InputSchema, "run_with": t.Name}
		if !t.inList() {
			e["run_with"] = toolReadWith
			if t.changesData() {
				e["run_with"] = toolChangeWith
			}
		}
		out = append(out, e)
	}
	res := map[string]any{fieldTools: out}
	asked := words(a.Job)
	switch {
	case len(out) == 0:
		// Not "it does not exist": it may be a right the person lacks.
		res[answerNext] = "No tool of this connection fits. Try other words once. Otherwise tell the user that this connection cannot do it, " +
			"and that a missing permission or a part of the platform that is off may be the reason."
	case !slices.ContainsFunc(found, func(t *mcpTool) bool { return t.namesMostOf(asked) }):
		res[answerNext] = sayNearestTools
	}
	return mcpFoundTools(res), nil
}

// mcpFoundTools is the answer of find_tools: names, texts and schemas of tools
// compiled into the server, which the result guard would cut (execTool).
type mcpFoundTools map[string]any

// rankTools sorts the tools that fit the job, the best first. A word counts
// more the fewer tools know it, and most in Find, the words people use.
func rankTools(tools []*mcpTool, job string) []*mcpTool {
	type entry struct {
		t     *mcpTool
		find  map[string]bool
		pairs map[string]bool
		name  map[string]bool
		text  map[string]bool
		score float64
	}
	set := func(list ...string) map[string]bool {
		m := map[string]bool{}
		for _, s := range list {
			for _, w := range words(s) {
				m[w] = true
			}
		}
		return m
	}
	entries := make([]*entry, len(tools))
	seen := map[string]int{}
	for i, t := range tools {
		e := &entry{t: t, find: set(t.jobWords()...), name: set(strings.ReplaceAll(t.Name, "_", " ")), text: set(t.Description), pairs: map[string]bool{}}
		for _, f := range append([]string{strings.ReplaceAll(t.Name, "_", " ")}, t.jobWords()...) {
			for _, p := range pairs(words(f)) {
				e.pairs[p] = true
			}
		}
		all := map[string]bool{}
		for _, m := range []map[string]bool{e.find, e.name, e.text} {
			for w := range m {
				all[w] = true
			}
		}
		for w := range all {
			seen[w]++
		}
		entries[i] = e
	}
	rare := func(w string) float64 { return math.Log(1 + float64(len(tools))/float64(1+seen[w])) }
	asked := words(job)
	for _, e := range entries {
		done := map[string]bool{}
		for _, w := range asked {
			if done[w] {
				continue
			}
			done[w] = true
			switch {
			case e.find[w], e.name[w]:
				e.score += 3 * rare(w)
			case e.text[w]:
				e.score += rare(w)
			}
		}
		for _, p := range pairs(asked) {
			if e.pairs[p] {
				e.score += 4
			}
		}
	}
	entries = slices.DeleteFunc(entries, func(e *entry) bool { return e.score < 1.5 })
	slices.SortStableFunc(entries, func(a, b *entry) int {
		switch {
		case a.score > b.score:
			return -1
		case a.score < b.score:
			return 1
		}
		return strings.Compare(a.t.Name, b.t.Name)
	})
	out := make([]*mcpTool, len(entries))
	for i, e := range entries {
		out[i] = e.t
	}
	return out
}

// fillers carry no job. Vietnamese ones are written without marks.
var fillers = strings.Fields(`a an the to of in on for and or is are i me my it this that with please can you do did be from what which how we our was cho toi cua la cac mot nay nao
	co va nhung di giup voi gi o dang duoc hay khong minh`)

// words are the words of s, lower case, without marks and without the
// plural s of English.
func words(s string) []string {
	plain, _, err := transform.String(transform.Chain(norm.NFD, runes.Remove(runes.In(unicode.Mn)), norm.NFC), s)
	if err != nil {
		plain = s
	}
	plain = strings.NewReplacer("đ", "d", "Đ", "d").Replace(plain)
	out := []string{}
	for _, w := range strings.FieldsFunc(strings.ToLower(plain), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(w) > 4 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
			w = strings.TrimSuffix(w, "s")
		}
		if !slices.Contains(fillers, w) {
			out = append(out, w)
		}
	}
	return out
}

func pairs(w []string) []string {
	out := []string{}
	for i := 1; i < len(w); i++ {
		out = append(out, w[i-1]+" "+w[i])
	}
	return out
}

// serverText reports whether result holds only text of the server itself.
func serverText(result any) bool {
	_, ok := result.(mcpFoundTools)
	return ok
}

func (h *MCPHandler) toolOrUnknown(name string) *mcpTool {
	if t := h.toolNamed(name); t != nil {
		return t
	}
	return &mcpTool{Name: mcpUnknownName}
}
