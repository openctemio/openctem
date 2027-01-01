package aievidence

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A request for another page never carries "likely false positive".
func TestFalsePositivePossible_AnotherPage(t *testing.T) {
	for name, tc := range map[string]struct {
		title, address, asked string
		possible              bool
	}{
		"the page of the title":         {"Cross-site scripting in q on /search", "", "https://app.example.com/search?q=1", true},
		"in a folder":                   {"Cross-site scripting on /search.", "", "https://app.example.com/shop/Search/", true},
		"any number":                    {"Order readable at /orders/{id}", "", "https://app.example.com/orders/12", true},
		"one of two":                    {"Open: /a and /b", "", "https://app.example.com/b", true},
		"another page":                  {"Cross-site scripting in q on /search", "", "https://app.example.com/robots.txt", false},
		"only the end of a name":        {"Open redirect at /go", "", "https://app.example.com/logo", false},
		"no page named":                 {"Cookie without Secure", "", "https://app.example.com/x", true},
		"a file of the machine":         {"Reads /etc/passwd", "", "https://app.example.com/download?f=1", true},
		"the address of the finding":    {"Cookie without Secure", "https://app.example.com/login", "https://app.example.com/login?a=1", true},
		"not the address":               {"Cookie without Secure", "https://app.example.com/login", "https://app.example.com/", false},
		"the address before the title":  {"Copy of /search", "https://app.example.com/old", "https://app.example.com/search", false},
		"address without a page":        {"Cookie without Secure", "https://app.example.com", "https://app.example.com/", true},
		"address without a page, other": {"Cookie without Secure", "https://app.example.com/", "https://app.example.com/a", false},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityHigh, tc.title)
			if err != nil {
				t.Fatal(err)
			}
			f.SetTitle(tc.title)
			if tc.address != "" {
				f.SetLocation(tc.address, 0, 0, 0, 0)
			}
			item := evidencedom.Item{Kind: evidencedom.KindHTTPExchange, HTTP: &evidencedom.HTTP{
				Request:  &evidencedom.HTTPRequest{Method: "GET", URL: tc.asked, HTTPVersion: "HTTP/1.1"},
				Response: &evidencedom.HTTPResponse{HTTPVersion: "HTTP/1.1", Status: 200, Body: "ok", Headers: []evidencedom.Header{{Name: "Content-Type", Value: "text/plain"}}}}}
			e := composeSeen(t, f, evidencedom.ForAI{Exchanges: 1, Items: []*evidencedom.Record{{Kind: item.Kind, Item: item, Role: evidencedom.RoleProof}}},
				aipolicy.ClassRestricted, nil, false)
			possible, _ := e.FalsePositivePossible(f, false)
			said := strings.Contains(strings.Join(e.Notes(aipolicy.ClassRestricted), "\n"), "another page")
			if possible != tc.possible || said == tc.possible {
				t.Errorf("possible %v, said %v, %+v", possible, said, e.Missing)
			}
		})
	}
}
