package docx

import (
	"html"
	"strings"
	"testing"
)

// Text that arrives in a value is never read as a tag of the document.
func TestRender_ValuesAreNotTags(t *testing.T) {
	for _, s := range []string{"{other}", "{#list}{/list}", "{{ finding.url }}", "${HOME}", "<%= 7*7 %>", "#{7*7}"} {
		out := render(t, docWith("<w:p><w:r><w:t>{title}</w:t></w:r></w:p>"), Data{"title": s, "other": "OTHER", "list": []string{"a"}})
		if !strings.Contains(html.UnescapeString(out), s) || strings.Contains(out, "OTHER") {
			t.Errorf("%q did not come out as text: %s", s, out)
		}
	}
}
