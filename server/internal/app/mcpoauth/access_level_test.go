package mcpoauth

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func levelNames(levels []AccessLevelView) string {
	out := make([]string, 0, len(levels))
	for _, l := range levels {
		out = append(out, string(l.Level)+"="+mcpoauth.Join(l.Scopes))
	}
	return strings.Join(out, "; ")
}

func TestAccessLevels(t *testing.T) {
	const reads = "assets:read findings:read "
	for name, c := range map[string]struct {
		asked, offered, held string
		all                  bool
		want                 string
	}{
		"everything the person may do": {asked: "mcp:read mcp:write", all: true,
			want: "all=mcp:read mcp:write; findings=mcp:findings.work mcp:read mcp:work; propose=mcp:read mcp:work; read=mcp:read"},
		"everyday work only":                {asked: "mcp:read mcp:work", all: true, want: "all=mcp:read mcp:work; read=mcp:read"},
		"work on findings":                  {asked: "mcp:read mcp:work mcp:findings.work", all: true, want: "all=mcp:findings.work mcp:read mcp:work; propose=mcp:read mcp:work; read=mcp:read"},
		"nothing but reading, so no choice": {asked: "mcp:read", all: true, want: "read=mcp:read"},
		"a comment scope of its own":        {asked: "mcp:findings.read mcp:findings.comment", all: true, want: "all=mcp:findings.comment mcp:findings.read; read=mcp:findings.read"},
		"the organization allows less": {asked: "mcp:read mcp:write", offered: "mcp:read mcp:work", all: true,
			want: "propose=mcp:read mcp:work; read=mcp:read"},
		"the organization lists the wide one only": {asked: "mcp:read mcp:write", offered: "mcp:read mcp:write", all: true,
			want: "all=mcp:read mcp:write; findings=mcp:findings.work mcp:read mcp:work; propose=mcp:read mcp:work; read=mcp:read"},
		"the organization allows reading": {asked: "mcp:read mcp:write", offered: "mcp:read", all: true, want: "read=mcp:read"},
		"somebody who only comments": {asked: "mcp:read mcp:write", held: reads + "findings:comment",
			want: "all=mcp:read mcp:write; propose=mcp:read mcp:work; read=mcp:read"},
		"somebody who only reads": {asked: "mcp:read mcp:write", held: reads, want: "read=mcp:read"},
		"no reading asked for":    {asked: "mcp:write", all: true, want: "all=mcp:write; findings=mcp:findings.work mcp:work; propose=mcp:work"},
	} {
		asked, err := mcpoauth.ParseScopes(c.asked)
		if err != nil {
			t.Fatal(err)
		}
		pol := tenantdom.MCPSettings{Scopes: strings.Fields(c.offered)}
		got := accessLevels(pol, asked, c.all, strings.Fields(c.held))
		if levelNames(got) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, levelNames(got), c.want)
		}
		// SECURITY: no level holds a permission that was not asked for, or a
		// scope the organization does not offer.
		for _, l := range got {
			for _, p := range mcpoauth.Permissions(l.Scopes) {
				if !strings.Contains(" "+strings.Join(mcpoauth.Permissions(asked), " ")+" ", " "+p+" ") {
					t.Errorf("%s: %s gives %s, which was not asked for", name, l.Level, p)
				}
			}
			for _, sc := range l.Scopes {
				if !allowsScope(pol, sc) {
					t.Errorf("%s: %s gives %s, which the organization does not offer", name, l.Level, sc)
				}
			}
		}
	}
}

// An application that nobody vouches for can call itself anything, so the
// person picks more than reading for it.
func TestStartLevel(t *testing.T) {
	levels := accessLevels(tenantdom.MCPSettings{}, []mcpoauth.Scope{mcpoauth.ScopeRead, mcpoauth.ScopeWrite}, true, nil)
	if got := startLevel(levels, true); got != AccessAll {
		t.Errorf("a verified application starts at %q", got)
	}
	if got := startLevel(levels, false); got != AccessRead {
		t.Errorf("an unverified application starts at %q", got)
	}
	if got := startLevel(levels[3:], true); got != "" {
		t.Errorf("without a choice: %q", got)
	}
}

func TestScopesOfLevel(t *testing.T) {
	asked := []mcpoauth.Scope{mcpoauth.ScopeRead, mcpoauth.ScopeWork}
	for level, want := range map[AccessLevel]string{"": "mcp:read mcp:work", AccessAll: "mcp:read mcp:work", AccessRead: "mcp:read"} {
		if got, err := scopesOfLevel(tenantdom.MCPSettings{}, asked, true, nil, level); err != nil || mcpoauth.Join(got) != want {
			t.Errorf("%q: %v %v", level, got, err)
		}
	}
	// A level that is not on the page gives nothing, a wider one least of all.
	for _, level := range []AccessLevel{AccessFindings, "everything"} {
		if got, err := scopesOfLevel(tenantdom.MCPSettings{}, asked, true, nil, level); !errors.Is(err, shared.ErrValidation) || got != nil {
			t.Errorf("%q: %v %v", level, got, err)
		}
	}
}
