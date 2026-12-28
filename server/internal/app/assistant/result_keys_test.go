package assistant

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
)

// The names in imported metadata are text from outside, like the values.
func TestPrepareResult_KeysAreCleanedAndMasked(t *testing.T) {
	m, err := aimask.New(make([]byte, aimask.KeySize), aimask.FullPolicy())
	if err != nil {
		t.Fatal(err)
	}
	const raw = `{"total":1,"untrusted_data":{"findings":[{"id":"` + findingA + `","title":"t",` +
		`"metadata":{"db-01.corp.example.com":"a","anna@example.com":"b","AKIAIOSFODNN7EXAMPLE":"c",` +
		`"no\u200bte":"hidden","note":"seen","password=hunter22secret":[{"db-02.corp.example.com":1}]},` +
		`"evi\u200bdence":"GET / HTTP/1.1"}]}}`
	p, err := prepareResult(Tool{Name: "list_findings", Class: aipolicy.ClassInternal}, raw, aipolicy.ClassInternal, m, newSeen())
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"corp.example", "anna@", "AKIA", "hunter22", "\u200b", `\u200b`, "HTTP/1.1"} {
		if strings.Contains(p.text, leak) {
			t.Errorf("%q reached the model: %s", leak, p.text)
		}
	}
	// Two names that become one keep both values.
	if !strings.Contains(p.text, `"hidden"`) || !strings.Contains(p.text, `"seen"`) || !json.Valid([]byte(p.text)) {
		t.Errorf("a value was lost: %s", p.text)
	}
	// Our own names stay as they are.
	for _, own := range []string{`"total"`, `"untrusted_data"`, `"findings"`, `"title"`, `"metadata"`} {
		if !strings.Contains(p.text, own) {
			t.Errorf("%s is gone: %s", own, p.text)
		}
	}
}
