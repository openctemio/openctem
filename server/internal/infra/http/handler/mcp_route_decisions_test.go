package handler

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/authzdoc"
)

// aiAgentRoutesFile records, for every REST route, the MCP tool that does the
// same or why there is none (docs/specs/mcp-connected-work.md, R7 and R8).
const aiAgentRoutesFile = "testdata/agent_routes.txt"

// aiAgentRouteReasons are the only reasons a route may have no tool. The head
// of aiAgentRoutesFile explains each.
var aiAgentRouteReasons = []string{"account", "admin", "browser", "machine", "open", "page", "platform", "public"}

type aiAgentRoute struct {
	tools  []string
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
		case "none:":
			r.reason = f[3]
			if len(f) != 4 || !slices.Contains(aiAgentRouteReasons, r.reason) {
				bad("%s: %q is no known reason (%s)", key, strings.Join(f[3:], " "), strings.Join(aiAgentRouteReasons, ", "))
			}
		default:
			bad("%s: want tool: or none:, got %q", key, f[2])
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
		"other word":       {"/a GET maybe: later", "want tool: or none:"},
		"two lines":        {"/a GET none: admin\n/a GET none: page", "two lines"},
		"not in order":     {"/b GET none: admin\n/a GET none: admin", "not in order"},
		"reason and words": {"/a GET none: admin really", "no known reason"},
	} {
		if _, p := parseAIAgentRoutes(c.line, exists); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: %v, want %q", name, p, c.want)
		}
	}
}
