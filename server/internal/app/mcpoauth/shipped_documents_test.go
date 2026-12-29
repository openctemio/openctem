package mcpoauth

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Every copy a release carries is a document the server would accept from its
// publisher, small, dated, and of a host the outbound proxy may look up.
func TestShippedDocuments(t *testing.T) {
	copies, err := shippedDocuments()
	if err != nil {
		t.Fatal(err)
	}
	if len(copies) == 0 || len(copies) > maxShippedDocuments {
		t.Fatalf("%d copies, want 1 to %d", len(copies), maxShippedDocuments)
	}
	hosts := httpsec.KnownServices(httpsec.ClassIdentity)
	for id, c := range copies {
		u, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(hosts, u.Hostname()) {
			t.Errorf("%s: its host is no known sign-in service", id)
		}
		if c.FetchedAt == nil || c.FetchedAt.After(time.Now()) || c.FetchedAt.Year() < 2026 {
			t.Errorf("%s: compared on %v", id, c.FetchedAt)
		}
		if c.ExpiresAt != nil {
			t.Errorf("%s: a copy counts as read", id)
		}
	}
	// The applications people were seen to need.
	for id, redirect := range map[string]string{
		"https://claude.ai/oauth/claude-code-client-metadata": "http://localhost/callback",
		"https://claude.ai/oauth/mcp-oauth-client-metadata":   "https://claude.ai/api/mcp/auth_callback",
		"https://vscode.dev/oauth/client-metadata.json":       "http://127.0.0.1:33418/",
	} {
		if c := copies[id]; c == nil || !slices.Contains(c.RedirectURIs, redirect) {
			t.Errorf("%s: %+v, want a copy with %s", id, c, redirect)
		}
	}
}

func TestShippedDocumentsRefusesABadList(t *testing.T) {
	good := `{"client_id":"https://a.example/c.json","client_name":"A","redirect_uris":["https://a.example/cb"]}`
	entry := func(id, day string) shippedEntry { return shippedEntry{ClientID: id, File: "a.json", Compared: day} }
	const id, today = "https://a.example/c.json", "2026-12-29"
	for name, c := range map[string]struct {
		entries []shippedEntry
		body    string
	}{
		"another address": {[]shippedEntry{entry("https://b.example/c.json", today)}, good},
		"not https":       {[]shippedEntry{entry("http://a.example/c.json", today)}, good},
		"no day":          {[]shippedEntry{entry(id, "")}, good},
		"twice":           {[]shippedEntry{entry(id, today), entry(id, today)}, good},
		"too large":       {[]shippedEntry{entry(id, today)}, good + string(make([]byte, cimdMaxBytes))},
		"no document":     {[]shippedEntry{entry(id, today)}, "{}"},
		"too many":        {make([]shippedEntry, maxShippedDocuments+1), good},
	} {
		if _, err := readShipped(c.entries, func(string) ([]byte, error) { return []byte(c.body), nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if m, err := readShipped([]shippedEntry{entry(id, today)}, func(string) ([]byte, error) { return []byte(good), nil }); err != nil || len(m) != 1 {
		t.Errorf("a good list: %v %v", m, err)
	}
}
