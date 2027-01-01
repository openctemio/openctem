package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: evidence is masked when it is read as well, whatever wrote the
// row. The stored record stays as it is.
func TestEvidenceAnswer_MasksAStoredRow(t *testing.T) {
	linksample.Check(t, func(s string) string {
		rec := &evidencedom.Record{ID: shared.NewID(), FindingID: shared.NewID(), Kind: evidencedom.KindHTTPExchange, Item: evidencedom.Item{
			Kind: evidencedom.KindHTTPExchange, Label: s, Text: s, Command: s, Extracted: []string{s},
			HTTP: &evidencedom.HTTP{
				Request:  &evidencedom.HTTPRequest{Method: "POST", URL: "https://h.example/", Headers: []evidencedom.Header{{Name: "X-Note", Value: s}}, Body: s},
				Response: &evidencedom.HTTPResponse{Status: 200, Headers: []evidencedom.Header{{Name: "X-Note", Value: s}}, Body: s},
			},
		}}
		before, err := json.Marshal(rec.Item)
		if err != nil {
			t.Fatal(err)
		}
		f, hidden, _ := placeless(t)
		answer, err := json.Marshal(toEvidenceItemResponse(rec, time.Now(), f, hidden))
		if err != nil {
			t.Fatal(err)
		}
		if after, _ := json.Marshal(rec.Item); string(after) != string(before) {
			t.Error("reading changed the stored record")
		}
		return safetext.WithoutHidden(string(answer))
	})
}

// A header is looked at with its name, and a value found in one place goes
// everywhere in the answer.
func TestEvidenceAnswer_MasksHeadersAndEchoes(t *testing.T) {
	rec := &evidencedom.Record{ID: shared.NewID(), FindingID: shared.NewID(), Kind: evidencedom.KindHTTPExchange, Item: evidencedom.Item{
		Kind: evidencedom.KindHTTPExchange, Extracted: []string{"first77 part"},
		HTTP: &evidencedom.HTTP{
			Request:  &evidencedom.HTTPRequest{Method: "GET", URL: "https://h.example/", Headers: []evidencedom.Header{{Name: "Cookie", Value: "a=«secret:cookie#1»; last88part"}}},
			Response: &evidencedom.HTTPResponse{Status: 200, Body: `password = "first77 part" ok`},
		},
	}}
	f, hidden, _ := placeless(t)
	b, err := json.Marshal(toEvidenceItemResponse(rec, time.Now(), f, hidden))
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, v := range []string{"first77", "last88part"} {
		if strings.Contains(out, v) {
			t.Errorf("%q is left in %s", v, out)
		}
	}
	for _, v := range []string{"«secret:cookie#1»", "password = ", " ok"} {
		if !strings.Contains(out, v) {
			t.Errorf("%q is missing in %s", v, out)
		}
	}
}
