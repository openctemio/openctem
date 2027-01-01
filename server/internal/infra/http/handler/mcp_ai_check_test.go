package handler

import (
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestCommentWithAResult(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	findings := &fakeFindingReader{finding: f}
	h := newTestMCPWithPentest(findings, &fakePentestReader{})
	conf, comments := &fakeConfirmer{}, &fakeCommenter{}
	h.SetWriteTools(conf, comments)
	call := func(extra string) (string, bool) {
		return resultText(wtAsking(t, h, []string{"findings:read", "findings:comment"},
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_finding_comment","arguments":{"finding_id":"`+wtFinding+`","content":"why"`+extra+`}}}`))
	}

	// The page shows the result beside the text, and the press stores both.
	if text, isErr := call(`,"result":"needs_person","needs":["sign_in"]`); isErr {
		t.Fatalf("refused: %s", text)
	}
	if s := conf.shown().Summary; !strings.Contains(s, "Conclusion of the application: needs_person") || !strings.Contains(s, "Still needed: sign_in") {
		t.Errorf("summary: %s", s)
	}
	if _, err := conf.press(h); err != nil || len(comments.added) != 1 {
		t.Fatalf("press: %v, %d written", err, len(comments.added))
	}
	if c := comments.added[0].Conclusion; c == nil || c.Result != "needs_person" || !slices.Equal(c.Needs, []string{"sign_in"}) {
		t.Errorf("stored with %+v", c)
	}

	// What does not fit is refused with the choices, before anybody is asked.
	asked := len(conf.rows)
	for extra, want := range map[string]string{
		`,"result":"closed"`:       "real, false_positive",
		`,"result":"needs_person"`: "needs is required",
		`,"needs":["sign_in"]`:     "needs goes with result",
	} {
		if text, isErr := call(extra); !isErr || !strings.Contains(text, want) {
			t.Errorf("%s: %v %s", extra, isErr, text)
		}
	}
	// Findings that stay with people take a comment, never a result.
	findings.finding = makePentestFinding(t)
	comments.pentest = true
	if text, isErr := call(`,"result":"real","known_by":"code"`); !isErr || !strings.Contains(text, "takes no result") {
		t.Errorf("pentest finding: %v %s", isErr, text)
	}
	if len(conf.rows) != asked || len(comments.added) != 1 {
		t.Error("a refused result asked the person or was written")
	}
}
