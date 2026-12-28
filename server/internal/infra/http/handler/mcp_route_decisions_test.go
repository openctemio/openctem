package handler

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/authzdoc"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// aiAgentRoutesFile records, for every REST route, the MCP tool that does the
// same or why there is none (docs/specs/mcp-connected-work.md, R7 and R8).
const aiAgentRoutesFile = "testdata/agent_routes.txt"

// aiAgentRouteReasons are the only reasons a route may have no tool. The head
// of aiAgentRoutesFile explains each.
var aiAgentRouteReasons = []string{"account", "admin", "browser", "machine", "open", "page", "platform", "public"}

type aiAgentRoute struct {
	tools []string
	// page: the tool prepares the case, and the person does it on the page.
	page   bool
	reason string
}

// parseAIAgentRoutes reads the list. Each problem names its line.
func parseAIAgentRoutes(text string, toolExists func(string) bool) (map[string]aiAgentRoute, []string) {
	out, problems := map[string]aiAgentRoute{}, []string{}
	last := ""
	for i, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		bad := func(format string, args ...any) {
			problems = append(problems, fmt.Sprintf("%s:%d: %s", aiAgentRoutesFile, i+1, fmt.Sprintf(format, args...)))
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			bad("want <path> <METHOD> tool: <name>... or <path> <METHOD> none: <reason>, got %q", line)
			continue
		}
		key := f[1] + " " + f[0]
		if _, dup := out[key]; dup {
			bad("%s has two lines", key)
		}
		if order := f[0] + " " + f[1]; order <= last {
			bad("%s is not in order (sorted by path, then method)", key)
		} else {
			last = order
		}
		var r aiAgentRoute
		switch f[2] {
		case "tool:":
			r.tools = f[3:]
			for _, name := range r.tools {
				if !toolExists(name) {
					bad("%s names the tool %q, which does not exist", key, name)
				}
			}
		case "page:":
			r.tools, r.page = f[3:], true
			for _, name := range r.tools {
				if !toolExists(name) {
					bad("%s names the tool %q, which does not exist", key, name)
				}
			}
		case "none:":
			r.reason = f[3]
			if len(f) != 4 || !slices.Contains(aiAgentRouteReasons, r.reason) {
				bad("%s: %q is no known reason (%s)", key, strings.Join(f[3:], " "), strings.Join(aiAgentRouteReasons, ", "))
			}
		default:
			bad("%s: want tool:, page: or none:, got %q", key, f[2])
		}
		out[key] = r
	}
	return out, problems
}

func TestEveryRouteHasAnAIAgentDecision(t *testing.T) {
	raw, err := os.ReadFile(aiAgentRoutesFile)
	if err != nil {
		t.Fatal(err)
	}
	twins := map[string][]string{} // route -> tools that return or do the same
	h := newFullMCP()
	names := map[string]bool{}
	for i := range h.tools {
		names[h.tools[i].Name] = true
		for _, key := range mcpToolTwins[h.tools[i].Name].routes {
			if !slices.Contains(twins[key], h.tools[i].Name) {
				twins[key] = append(twins[key], h.tools[i].Name)
			}
		}
	}
	decided, problems := parseAIAgentRoutes(string(raw), func(n string) bool { return names[n] })
	for _, p := range problems {
		t.Error(p)
	}
	routes, err := authzdoc.ParseRoutes("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) < 1000 {
		t.Fatalf("only %d routes parsed", len(routes))
	}
	exists := map[string]bool{}
	for _, r := range routes {
		key := r.Key()
		if exists[key] {
			continue
		}
		exists[key] = true
		d, ok := decided[key]
		if !ok {
			t.Errorf("%s has no line in %s: add `%s %s tool: <tool>` or `%s %s none: <reason>`", key, aiAgentRoutesFile, r.Path, r.Method, r.Path, r.Method)
			continue
		}
		// The parity table is the other half: both name the same tools.
		want := slices.Clone(twins[key])
		slices.Sort(want)
		if d.page {
			continue // a page is no twin: the tool itself changes nothing there
		}
		if !slices.Equal(want, d.tools) {
			t.Errorf("%s: %s says %v, mcpToolTwins says %v", key, aiAgentRoutesFile, d.tools, want)
		}
	}
	for key := range decided {
		if !exists[key] {
			t.Errorf("%s in %s is no route: delete its line", key, aiAgentRoutesFile)
		}
	}
}

func TestAIAgentRouteListRefusesMistakes(t *testing.T) {
	exists := func(n string) bool { return n == "get_finding" }
	if got, p := parseAIAgentRoutes("# head\n\n/a GET tool: get_finding\n/a POST none: admin\n", exists); len(p) != 0 || len(got) != 2 || got["POST /a"].reason != "admin" {
		t.Fatalf("a good list: %v %v", got, p)
	}
	for name, c := range map[string]struct{ line, want string }{
		"unknown tool":     {"/a GET tool: nothing", "does not exist"},
		"unknown reason":   {"/a GET none: because", "no known reason"},
		"no decision":      {"/a GET", "want <path>"},
		"other word":       {"/a GET maybe: later", "want tool:, page: or none:"},
		"two lines":        {"/a GET none: admin\n/a GET none: page", "two lines"},
		"not in order":     {"/b GET none: admin\n/a GET none: admin", "not in order"},
		"reason and words": {"/a GET none: admin really", "no known reason"},
	} {
		if _, p := parseAIAgentRoutes(c.line, exists); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: %v, want %q", name, p, c.want)
		}
	}
}

// aiAgentWebOnlyFile lists the routes an ordinary person uses that no
// application can do for them yet.
const aiAgentWebOnlyFile = "testdata/agent_routes_web_only.txt"

// What an ordinary person can do, an application can do for them: at once,
// after they confirmed it, or by preparing the page where they do it (tool:
// or page: in aiAgentRoutesFile). The routes without one are in
// aiAgentWebOnlyFile. That list only gets shorter: a new route needs one of
// the three ways, or a reason a maintainer agreed to.
func TestOrdinaryWorkHasAWayThroughAnApplication(t *testing.T) {
	raw, err := os.ReadFile(aiAgentRoutesFile)
	if err != nil {
		t.Fatal(err)
	}
	decided, _ := parseAIAgentRoutes(string(raw), func(string) bool { return true })
	listRaw, err := os.ReadFile(aiAgentWebOnlyFile)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(string(listRaw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || (f[2] != "not-yet" && (f[2] != "because" || len(f) < 6)) {
			t.Errorf("%s: want `<path> <METHOD> not-yet` or `<path> <METHOD> because <reason>`, got %q", aiAgentWebOnlyFile, line)
			continue
		}
		listed[f[1]+" "+f[0]] = true
	}
	routes, err := authzdoc.ParseRoutes("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	webOnly := map[string]bool{}
	for _, r := range routes {
		if reason := decided[r.Key()].reason; reason == "open" || reason == "browser" || (reason == "admin" && ordinaryPersonMay(r.Gate)) {
			webOnly[r.Key()] = true
		}
	}
	for _, key := range slices.Sorted(maps.Keys(webOnly)) {
		if !listed[key] {
			method, path, _ := strings.Cut(key, " ")
			t.Errorf("%s: an ordinary person can do this and no application can do it for them. Give it a tool (tool:), let a tool prepare its page "+
				"(page:), or, where a maintainer agrees, add `%s %s because <reason>` to %s", key, path, method, aiAgentWebOnlyFile)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(listed)) {
		if !webOnly[key] {
			t.Errorf("%s has a way now, or is gone: delete its line from %s", key, aiAgentWebOnlyFile)
		}
	}
}

// ordinaryPersonMay reports whether the role "member" passes the gate.
func ordinaryPersonMay(g authzdoc.Gate) bool {
	if !g.Gated() || g.MinRole != "" || len(g.Other) > 0 {
		return false
	}
	has := func(p string) bool { return permission.HasPermission(tenant.RoleMember, permission.Permission(p)) }
	for _, p := range g.Permissions {
		if !has(p) {
			return false
		}
	}
	for _, group := range g.AnyOf {
		if !slices.ContainsFunc(group, has) {
			return false
		}
	}
	return true
}
