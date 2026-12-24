package ticketmap

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// credentials is one sample of each kind safetext.RedactSecrets knows: the
// text and the part that must not leave. They are put together here so no
// file carries a credential shape.
func credentials() map[string][2]string {
	body := "Zq7Rk2Vw9Xb4Nc6Mt8Yp3Ls5"
	upper := strings.ToUpper(body)[:16]
	return map[string][2]string{
		"private key":     {"-----BEGIN RSA PRIVATE KEY-----\n" + body + body + "\n-----END RSA PRIVATE KEY-----", body},
		"cookie":          {"Cookie: sid=" + body, body},
		"bearer":          {"Authorization: Bearer " + body, body},
		"assignment":      {"password=" + body, body},
		"cloud key id":    {"AK" + "IA" + upper, upper},
		"signed token":    {"ey" + "J" + body + "." + body + "." + body, body},
		"github token":    {"gh" + "p_" + body, body},
		"github pat":      {"github" + "_pat_" + body, body},
		"slack token":     {"xo" + "xb-" + body, body},
		"slack app token": {"xa" + "pp-" + body, body},
		"google key":      {"AI" + "za" + (body + body)[:35], body},
		"google token":    {"ya" + "29." + body, body},
	}
}

var textField = Target{FieldID: "customfield_1", Schema: FieldSchema{Type: "string"}}

func renderText(t *testing.T, kind ObjectKind, tpl string, v Values) string {
	t.Helper()
	spec := Spec{Minimization: MinFull, Fields: []Row{
		{ID: "x", Source: Source{Kind: SourceTemplate, Template: tpl}, Target: textField, Direction: DirOut}}}
	r := RenderOutbound(kind, spec, v, nil, RenderOptions{Redact: safetext.RedactSecrets, Creating: true})
	s, _ := r.Fields["customfield_1"].(string)
	return s
}

// assertGone fails when a recognizable part of the credential is in out, in
// any letter case.
func assertGone(t *testing.T, out, secret string) {
	t.Helper()
	if part := strings.ToLower(secret[:8]); strings.Contains(strings.ToLower(out), part) {
		t.Errorf("a credential left: %q", out)
	}
}

// A filter changes the text (letter case, length), so a credential is masked
// in the value, before the filter can make it unrecognizable.
func TestRender_FiltersNeverUncoverACredential(t *testing.T) {
	filters := []string{"", "| upper", "| lower", "| truncate:14", "| truncate:22", "| truncate:30", "| truncate:50",
		"| first", "| join:\", \"", "| default:\"-\"", "| lower | truncate:22", "| upper | join:\"/\""}
	for name, c := range credentials() {
		for _, f := range filters {
			for _, o := range []struct {
				kind ObjectKind
				path string
				v    Value
			}{
				{ObjectFinding, "finding.title", Text(c[0])},
				{ObjectFinding, "finding.description", Text("found:\n" + c[0] + "\nin it")},
				{ObjectFinding, "finding.tags", List(c[0], "web")},
				{ObjectTask, "task.title", Text(c[0])},
				{ObjectTask, "task.description", Text("found:\n" + c[0])},
				{ObjectTask, "task.findings_table", Value{Table: &Table{Header: []string{"Finding"}, Rows: [][]string{{c[0]}}}}},
			} {
				t.Run(name+" "+o.path+" "+f, func(t *testing.T) {
					assertGone(t, renderText(t, o.kind, "{{ "+o.path+" "+f+" }}", Values{o.path: o.v}), c[1])
				})
			}
		}
	}
}

// A credential split across two values is whole only in the rendered text:
// the pass after rendering still masks it.
func TestRender_CredentialSplitAcrossValues(t *testing.T) {
	c := credentials()["github token"]
	v := Values{"finding.title": Text(c[0][:6]), "finding.tool": Text(c[0][6:])}
	assertGone(t, renderText(t, ObjectFinding, "{{ finding.title }}{{ finding.tool }}", v), c[0][6:])
	v = Values{"finding.tool": Text(c[1])}
	assertGone(t, renderText(t, ObjectFinding, "password: {{ finding.tool }}", v), c[1])
}

// A join row (no template) and labels follow the same rule.
func TestRender_ListRowsMaskEachValue(t *testing.T) {
	for name, c := range credentials() {
		t.Run(name, func(t *testing.T) {
			spec := Spec{Minimization: MinFull, Fields: []Row{
				{ID: "j", Source: Source{Kind: SourceAttr, Attr: "finding.tags"}, Target: textField, Direction: DirOut, Transform: Transform{Kind: TransformJoin, Separator: "/"}},
				{ID: "l", Source: Source{Kind: SourceAttr, Attr: "finding.tags"}, Target: Target{FieldID: "labels", Schema: FieldSchema{Type: "array", Items: "string"}}, Direction: DirOut},
			}}
			r := RenderOutbound(ObjectFinding, spec, Values{"finding.tags": List("web", c[0])}, nil, RenderOptions{Redact: safetext.RedactSecrets, Creating: true})
			assertGone(t, fmt.Sprint(r.Fields), c[1])
			if !strings.Contains(fmt.Sprint(r.Fields), "web") {
				t.Errorf("the other value is gone: %v", r.Fields)
			}
		})
	}
}

// Text that arrives in a value is never read as a placeholder.
func TestRender_ValuesAreNotTemplates(t *testing.T) {
	for _, s := range []string{"{{ finding.url }}", "{{finding.description}}", "{{.trigger.x}}", "{severity}", "${HOME}", "<%= 7*7 %>", "#{7*7}"} {
		v := Values{"finding.title": Text(s), "finding.url": Text("https://console.example.test/f/1"),
			"finding.description": Text("the description"), "finding.tags": List(s)}
		if got := renderText(t, ObjectFinding, "{{ finding.title }} {{ finding.tags | join:\" \" }}", v); got != s+" "+s {
			t.Errorf("value %q came out as %q", s, got)
		}
	}
}

// A link leaves without masking, so an attribute has this type only when the
// platform builds its value (console address, object id). A link that came
// from a scanner or a person is a text attribute.
func TestLinkAttributesAreBuiltByThePlatform(t *testing.T) {
	built := map[string]bool{"finding.url": true, "task.url": true} // internal/app/ticketmap/values.go
	n := 0
	for _, kind := range []ObjectKind{ObjectFinding, ObjectTask} {
		for _, a := range Catalog(kind) {
			if a.Type != TypeLink {
				continue
			}
			n++
			if !built[a.Path] {
				t.Errorf("%s is a link: show that the platform builds it, or make it text", a.Path)
			}
		}
	}
	if n != len(built) {
		t.Errorf("%d link attributes, want %d", n, len(built))
	}
}

// Many placeholders of a long value never build a text much longer than the
// tracker takes.
func TestTemplate_OutputIsBounded(t *testing.T) {
	long := strings.Repeat("é", 200_000)
	many := make([]string, 20_000)
	for i := range many {
		many[i] = "t"
	}
	v := Values{"finding.description": Text(long), "finding.tags": List(many...)}
	for name, src := range map[string]string{
		"placeholders": strings.Repeat("{{finding.description}}", MaxTemplateRunes/23),
		"separator":    "{{ finding.tags | join:\"" + strings.Repeat("-", 3000) + "\" }}",
	} {
		t.Run(name, func(t *testing.T) {
			tpl, err := ParseTemplate(ObjectFinding, src)
			if err != nil {
				t.Fatal(err)
			}
			if n := utf8.RuneCountInString(tpl.Render(v)); n > maxRenderedRunes {
				t.Errorf("%d characters, at most %d", n, maxRenderedRunes)
			}
			if n := utf8.RuneCountInString(renderText(t, ObjectFinding, src, v)); n != maxTextRunes {
				t.Errorf("the field has %d characters, want %d", n, maxTextRunes)
			}
		})
	}
}

func TestTruncateRunes(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"", 3, ""}, {"abc", 3, "abc"}, {"abcd", 3, "ab…"}, {"éèêë", 3, "éè…"}, {"éèê", 3, "éèê"}, {"éè", 1, "é"}, {"ab", 0, ""}} {
		if got := truncateRunes(c.in, c.n); got != c.want {
			t.Errorf("truncateRunes(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}
