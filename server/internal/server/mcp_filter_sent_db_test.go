package server

// A connected application filters findings only by what it is sent
// (docs/specs/mcp-finding-details.md, R32 to R35), over the real endpoint.

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// toldApart returns the part of rest, behind known, up to which an answer depends
// on a text that is not sent. It is empty when the filter does not look at it.
func toldApart(known, rest string, ask func(text string) string) string {
	for i := range len(rest) {
		right, wrong := ask(known+rest[:i+1]), ask(known+rest[:i]+"!")
		if right == wrong {
			return rest[:i]
		}
	}
	return rest
}

// quietly is an answer without what the caller typed itself, as it is and as it
// stands in the link of the list (console_url).
func quietly(out, typed string) string {
	return strings.NewReplacer(typed, "", url.QueryEscape(typed), "").Replace(out)
}

// asker calls tools as the person's application, over a new connection every
// few calls: one connection may not ask that often.
func (r *mcpPermRig) asker(p mcpPerson, details bool) func(tool string, args map[string]any) string {
	calls := 0
	return func(tool string, args map[string]any) string {
		if calls%40 == 0 {
			p.app = r.connect(r.tenantA, p.id, mcpoauth.ScopeFindingsRead)
			if details {
				r.allowDetails(r.tenantA, p)
			}
		}
		calls++
		out := r.answer(p, tool, args)
		if strings.Contains(out, "rate_limited") {
			r.t.Fatalf("a limit ends the test: %.300s", out)
		}
		return out
	}
}

func TestMCP_AnApplicationFiltersByWhatItIsSent(t *testing.T) {
	r := newMCPRequestRig(t)
	const address = "https://kim:Qw7rtz@shop.example.com/reset?code=7f3a9c"
	r.findingAt("Reset link "+address+" can be used twice", address)
	code := r.findingAt("A fixed value in the source", "src/internal/zq7x.go")
	r.exec(`UPDATE findings SET source = 'sast', description = 'Seen by the night shift, room 4711' WHERE id = $1`, code)

	for _, tc := range []struct{ name, field, known, rest string }{
		{"query value", "file_path", "code=", "7f3a9c"},
		{"password of an address", "file_path", "kim:", "Qw7rtz"},
		{"file", "file_path", "src/internal/", "zq7x.go"},
		{"description", "description", "night shift, room ", "4711"},
	} {
		// A person each: nobody can save that many views.
		p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
		ask := r.asker(p, false)
		for way, args := range map[string]func(text string) map[string]any{
			"search":        func(s string) map[string]any { return map[string]any{"search": s} },
			"filter, words": func(s string) map[string]any { return map[string]any{"filter": `"` + s + `"`} },
			"filter, field": func(s string) map[string]any { return map[string]any{"filter": tc.field + `~"` + s + `"`} },
			"filter, not":   func(s string) map[string]any { return map[string]any{"filter": `-` + tc.field + `~"` + s + `"`} },
			"filter, one of": func(s string) map[string]any {
				return map[string]any{"filter": `(severity=low OR ` + tc.field + `~"` + s + `")`}
			},
			"since a time, all states": func(s string) map[string]any {
				return map[string]any{"updated_after": "2020-01-01", "filter": tc.field + `~"` + s + `"`}
			},
		} {
			// The list and its total, the tool called directly and through read_with.
			if got := toldApart(tc.known, tc.rest, func(s string) string { return quietly(ask("list_findings", args(s)), s) }); got != "" {
				t.Errorf("%s, %s: the answer depends on %q", tc.name, way, got)
			}
			if got := toldApart(tc.known, tc.rest, func(s string) string {
				return quietly(ask("read_with", map[string]any{"tool": "list_findings", "arguments": args(s)}), s)
			}); got != "" {
				t.Errorf("%s, %s through read_with: the answer depends on %q", tc.name, way, got)
			}
		}
		if got := toldApart(tc.known, tc.rest, func(s string) string {
			view := r.saveView(p, "view "+r.uid(), tc.field+"_contains="+s)
			return quietly(ask("list_findings", map[string]any{"view": view}), s)
		}); got != "" {
			t.Errorf("%s, saved view: the answer depends on %q", tc.name, got)
		}
		if got := toldApart(tc.known, tc.rest, func(s string) string {
			view := r.saveView(p, "view "+r.uid(), "q="+s)
			return quietly(ask("list_findings", map[string]any{"view": view}), s)
		}); got != "" {
			t.Errorf("%s, words of a saved view: the answer depends on %q", tc.name, got)
		}
	}

	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	ask := r.asker(p, false)
	// A refusal names the switch; an empty list would read as "nothing found".
	view := r.saveView(p, "Internal code", "file_path_contains=src/internal")
	sorted := r.saveView(p, "By file", "sort=file_path")
	for name, args := range map[string]map[string]any{
		"filter":             {"filter": `file_path~"src/internal"`},
		"description":        {"filter": `description~"night"`},
		"order":              {"sort": "file_path"},
		"order, descending":  {"sort": "-file_path"},
		"saved view":         {"view": view},
		"order of a view":    {"view": sorted},
		"a view and a state": {"view": view, "state": "open"},
	} {
		out := ask("list_findings", args)
		if !strings.Contains(out, "Settings, Outside AI apps (MCP), Policy") || strings.Contains(out, "untrusted_data") {
			t.Errorf("%s: %.600s", name, out)
		}
		if _, isView := args["view"]; isView != strings.Contains(out, "this application cannot use this view") {
			t.Errorf("%s: %.600s", name, out)
		}
	}
	// What is sent is found.
	for _, words := range []string{"reset link", "fixed value"} {
		if out := ask("list_findings", map[string]any{"search": words}); len(idsIn(t, out, "untrusted_data", "findings")) != 1 {
			t.Errorf("%q is not found: %.600s", words, out)
		} else if !strings.Contains(out, "did not look at") {
			t.Errorf("%q: nothing says what the search left out: %.600s", words, out)
		}
	}
	// The person's own page is as before.
	if code, body := r.call(p.web, "GET", "/api/v1/findings?file_path_contains=zq7x&per_page=10", nil); code != 200 || len(idsIn(t, body, "data")) != 1 {
		t.Errorf("the page: %d %.400s", code, body)
	}
}

func TestMCP_WithDetailsAnApplicationFiltersByTheFile(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	const address = "https://kim:Qw7rtz@shop.example.com/reset?code=7f3a9c&password=hunter42x"
	r.findingAt("Reset link "+address, address)
	inCode, closed := r.findingAt("A fixed value", "src/internal/zq7x.go"), r.findingAt("Seen by the red team", "src/internal/zq7x.go")
	r.findingAt("A letter", "outbox/jane.doe@example.com.txt")
	r.findingAt("A profile", "users/kim.roe%40example.com/profile")
	r.findingAt("Two in one", "app/part-9z https://shop.example.com/a")
	r.exec(`UPDATE findings SET source = 'red_team' WHERE id = $1`, closed)
	// A scan's finding that was taken into a pentest campaign: its details are not shared either.
	campaign := r.uid()
	r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, tlp) VALUES ($1, $2, $3, 'amber')`, campaign, r.tenantA.String(), xoName("campaign"))
	r.exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, r.findingAt("Taken into a campaign", "src/internal/zq7x.go"), campaign)
	r.exec(`UPDATE findings SET description = 'Seen by the night shift' WHERE id = $1`, inCode)
	ask := r.asker(p, true)
	view := r.saveView(p, "Internal code", "file_path_contains=src/internal")
	for name, tc := range map[string]struct {
		args map[string]any
		want []string
	}{
		"file":                      {map[string]any{"filter": `file_path~"src/internal"`}, []string{inCode}},
		"file, any case":            {map[string]any{"filter": `file_path~"SRC/Internal"`}, []string{inCode}},
		"file, in the words":        {map[string]any{"search": "zq7x"}, []string{inCode}},
		"saved view":                {map[string]any{"view": view}, []string{inCode}},
		"address":                   {map[string]any{"filter": `file_path~"shop.example.com/reset"`}, nil},
		"a value that is sent":      {map[string]any{"filter": `file_path~"letter"`}, nil},
		"a place that is not there": {map[string]any{"filter": `file_path~"src/other"`}, nil},
	} {
		if got := idsIn(t, ask("list_findings", tc.args), "untrusted_data", "findings"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// Login data and people are no part of a filter, whatever the switch says.
	for _, tc := range []struct{ name, known, rest string }{
		{"password of an address", "kim:", "Qw7rtz"},
		{"password in a query", "password=", "hunter42x"},
		{"person", "outbox/", "jane.doe"},
		{"person, encoded", "users/", "kim.roe"},
		{"file in front of an address", "app/", "part-9z"},
	} {
		for way, args := range map[string]func(s string) map[string]any{
			"search": func(s string) map[string]any { return map[string]any{"search": s} },
			"filter": func(s string) map[string]any { return map[string]any{"filter": `file_path~"` + s + `"`} },
		} {
			if got := toldApart(tc.known, tc.rest, func(s string) string { return quietly(ask("list_findings", args(s)), s) }); got != "" {
				t.Errorf("%s, %s: the answer depends on %q", tc.name, way, got)
			}
		}
	}
	for _, args := range []map[string]any{{"filter": `description~"night"`}, {"sort": "file_path"}} {
		if out := ask("list_findings", args); !strings.Contains(out, "invalid_argument") || strings.Contains(out, "Policy") {
			t.Errorf("%v: %.600s", args, out)
		}
	}
}

// sentTexts are texts with something in them that is not sent.
var sentTexts = []string{
	"Reset link https://kim:Qw7rtz@shop.example.com/reset?code=7f3a9c#part-two can be used twice",
	"(see https://shop.example.com/a?x=11aa&y=22bb), and http://kim@db.example.com:8080/z;v=1?q",
	"HTTPS://KIM:PW12@SHOP.EXAMPLE.COM/?Q=SECRETS and https://a.example.com/https://b.example.com/?c=dd",
	"https://bad host/%zz?x=1 https://shop.example.com/%zz/path?code=99 https://[::1]:80/x?y=zz",
	"https://us[er:p4ss@shop.example.com/reset https://shop.example.com:port/x https://sh\\op.example.com/x",
	"db password=hunter42 token: abcd1234, api_key = 'kk 99 kk' auth: zzzz9 {\"client_secret\": \"s3cr3t\"}",
	`escaped {\"password\": \"hunter42\"} and https:\/\/kim:pw12@example.com\/x`,
	"ftp://kim:pw12@files.example.com/x and postgres://app:pg99@db/x",
	"Authorization: Bearer abcdefgh12345678 and bearer zyxwvuts98765432, Cookie: sid=9f9f9f; theme=dark",
	"Set-Cookie: sid=abc123def; Path=/ and DB_PASSWORD=qwerty PGPASSWORD=asdfgh",
	"AKIA" + "IOSFODNN7EXAMPLE " + "ghp" + "_0123456789abcdefghijABCDEFGHIJ0123 " + "xoxb" + "-123456789012-abcdef",
	"eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlX2hlcmU",
	"pass\u200bword=hunter42 https://shop.example.com/\u200b?code=77 pa\u017f\u017fword=hunter43 to\u212aen=hunter44",
	"https://shop.example.com/a?code=7f\u00a0seven https://shop.example.com/a?code=\"quoted\"",
	"Order list: https is off, key=k3y9, TOKEN : t0k3n and Cookie\t: c00kie",
	"out/jane.doe@example.com.txt +84 912 345 678 and 4111 1111 1111 1111 and 079-12-3456",
	// One rule each, so that none stands in for another.
	"see https://kim:pw12@shop.example.com/x", `see https:\/\/kim:pw12@example.com\/x`, "see https://bad host/%zz",
	"password: hunter42", "DB_PASSWD: hunter42", "pwd=hunter42", "client_secret=hunter42", "id_token: hunter42", "api-key: hunter42",
	"auth: hunter42", "Cookie: sid=9f9f9f", "sent bearer zyxwvuts98765432", "password=hunter42 then: more", "password:hunter42 = more",
	"AKIA" + "IOSFODNN7EXAMPLE", "ghp" + "_0123456789abcdefghijABCDEFGHIJ0123", "pass\u200bword=hunter42", "to\u212aen=hunter42",
	"out/jane.doe@example.com.txt", "/users/jane.doe%40example.com/profile", "out/+84 912 345 678.txt",
	"src/part https://shop.example.com/a", "src/part HTTP://shop.example.com/a",
	strings.Repeat("long ", 47) + "ghp" + "_0123456789abcdefghijABCDEFGHIJ0123 behind the end",
	strings.Repeat("long ", 60) + "behind the end",
}

// leakTexts are titles and places of a leaked secret with the value, or
// something like it, in them.
var leakTexts = []string{
	"Leaked key Zq7xK2mP9wLt4vNb8R in config", "Zq7xK2mP9wLt4vNb8R", "key:Zq7xK2mP9wLt4vNb8R", "src/Zq7xK2mP9wLt4vNb8R/app.go",
	"backup/zq7xk2mp9wlt4vnb8r.txt", "a/QwErTyUiOpAsDfGh/b", "out/qwertyuiopasdfghjklzxcvbnmqwertyuiopasdfgh.txt",
	"Found hunter42 in app.env", "deadbeefdeadbeefdeadbeefdeadbeef seen", "8d1f0c1e-2b3a-4c5d-9e8f-0a1b2c3d4e5f in main.tf",
	"value QUJDREVGR0hJSktMTU5PUFFSU1RVVg== here", "SG" + ".abcdefghijklmnopqrstuv.wxyz0123456789 in mail.go",
	"a%2Fb%3DZq7xK2mP9wLt4v", "Xk9~fj3.dk2~fj4.sl5 in vault.yml", "Zq7xK2mP9\u200bwLt4vNb8R split", "migrations/20261229190000_finding_checks.up.sql",
}

func sentFinding(t *testing.T, source vulnerability.FindingSource) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// sentPlace is the place of a finding as an application with details is sent it.
func sentPlace(t *testing.T, source vulnerability.FindingSource, path string) string {
	t.Helper()
	f := sentFinding(t, source)
	f.SetLocation(path, 1, 1, 0, 0)
	parts := []findingdetails.Part{findingdetails.PartLocation}
	if source == vulnerability.FindingSourceSecret { // its evidence names the file again, and reads nothing stored apart
		parts = append(parts, findingdetails.PartEvidence)
	}
	sent, err := findingdetails.NewService(nil, nil, nil).Read(t.Context(), []*vulnerability.Finding{f}, parts, shared.ID{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, out := sent[f.ID()], ""
	if at := d.Location; at != nil {
		out = at.Address + at.File
	}
	if d.Secret != nil {
		out += "\n" + d.Secret.File
	}
	return out
}

// The conditions in SQL never match what the application is not sent: every
// three characters of a text are looked for, and what is found has to be in the
// text as Go cleans it.
func TestSentSQL_NeverMatchesWhatIsNotSent(t *testing.T) {
	r := newMCPPermRig(t)
	matched := func(source vulnerability.FindingSource, text, clause string, needles []string) []string {
		t.Helper()
		patterns := make([]string, len(needles))
		for i, n := range needles {
			patterns[i] = "%" + filterspec.EscapeLike(n) + "%"
		}
		var out []string
		rows, err := r.db.QueryContext(t.Context(), `SELECT n.i FROM (SELECT $1::text AS title, $1::text AS file_path, $3::text AS source, 'vulnerability' AS finding_type, NULL::text AS secret_type) findings,
			unnest($2::text[]) WITH ORDINALITY AS n(needle, i) WHERE `+clause+` ORDER BY n.i`, text, pq.Array(patterns), source.String())
		if err != nil {
			t.Fatalf("%v\n%s", err, clause)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var i int
			if err := rows.Scan(&i); err != nil {
				t.Fatal(err)
			}
			out = append(out, needles[i-1])
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, tc := range map[string]struct {
		clause string
		sent   func(vulnerability.FindingSource, string) string
	}{
		"title": {findingdetails.SentTitleSQL(), func(source vulnerability.FindingSource, s string) string {
			seen, _ := safetext.CleanForModel(findingdetails.Title(sentFinding(t, source), s, false))
			return safetext.Truncate(safetext.RedactSecrets(seen), safetext.MaxTitleRunes)
		}},
		"file": {findingdetails.SentPlaceSQL(), func(source vulnerability.FindingSource, s string) string { return sentPlace(t, source, s) }},
	} {
		clause := strings.ReplaceAll(tc.clause, "{arg}", "n.needle")
		for _, source := range []vulnerability.FindingSource{vulnerability.FindingSourceSAST, vulnerability.FindingSourceSecret} {
			for _, text := range slices.Concat(sentTexts, leakTexts) {
				var needles []string
				for from := range text {
					if part := []rune(text[from:]); len(part) >= 3 {
						needles = append(needles, string(part[:3]))
					}
				}
				sent := strings.ToLower(tc.sent(source, text))
				for _, n := range matched(source, text, clause, needles) {
					if !strings.Contains(sent, strings.ToLower(n)) {
						t.Errorf("%s of %s: %q is found in %q, which is sent as %q", name, source, n, text, sent)
					}
				}
			}
		}
		// A title is found by the text in front of an address. A place with an address is sent as an address, without that text.
		const addressed = "Seen at https://shop.example.com/a/b"
		if got := len(matched(vulnerability.FindingSourceSAST, addressed, clause, []string{"seen at"})); (got == 1) != (name == "title") {
			t.Errorf("%s: %q is found %d times", name, addressed, got)
		}
		// Most texts have nothing to hide and are found as before.
		for text, needle := range map[string]string{
			"SQL injection in the search form":       "sql INJ",
			"Khách hàng xem được đơn của người khác": "được đơn",
			"TLS 1.0 is enabled: 100% of hosts":      "0% of",
			"src/internal/key_rotation.go":           "KEY_",
			"Server key is weak (1024 bits)":         "key is",
			"Open port: 8443 = admin page":           "= ADMIN",
			"Default password: change it":            "default pass",
			`C:\src\shop\app.env`:                    `shop\app`,
		} {
			for _, source := range []vulnerability.FindingSource{vulnerability.FindingSourceSAST, vulnerability.FindingSourceSecret} {
				want := 1
				if source == vulnerability.FindingSourceSecret && (strings.ContainsAny(text, "=%") || name == "file" && strings.Contains(text[2:], ":")) {
					want = 0 // a value can be written with or behind these, so such a text of a leaked secret is not searched; the ":" of a drive hides nothing
				}
				if got := len(matched(source, text, clause, []string{needle})); got != want {
					t.Errorf("%s of %s: %q is found %d times in %q, want %d", name, source, needle, got, text, want)
				}
			}
		}
	}
}
