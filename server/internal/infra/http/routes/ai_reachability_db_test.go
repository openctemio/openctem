package routes

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aianalysis"
)

// docs/specs/ai-reachability-facts.md, R6 and R8: a lower severity rests on
// reachability only when the platform itself says "not reachable", and it stays a
// request a person decides.
func TestAIExecutor_LowerSeverityNeedsAnEstablishedFact_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	ask := func(f, quote string) aianalysis.ActionOutcome {
		t.Helper()
		h.model.reply = fmt.Sprintf(`{"suggestions":[
 {"kind":"severity","payload":{"severity":"low","reason":"Internal only."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.internet_accessible","quote":%q}]}
]}`, quote)
		d, err := h.analyze(a, f, "triage.v1")
		if err != nil {
			t.Fatal(err)
		}
		return outcomes(d)["severity"]
	}
	const private = "not reachable (the asset is marked private)"
	for name, c := range map[string]struct {
		in    aiFixedInputs
		quote string
		want  aianalysis.ActionOutcome
	}{
		"the old word on a private asset": {aiFixedInputs{}, "false", aianalysis.ActionCommented},
		"nobody said":                     {aiFixedInputs{exposure: "unknown"}, "not known (nothing recorded says whether it can be reached)", aianalysis.ActionCommented},
		"a public asset":                  {aiFixedInputs{exposure: "public"}, "reachable (the asset is public)", aianalysis.ActionCommented},
		"the asset cannot be read again":  {aiFixedInputs{reachErr: errors.New("down")}, private, aianalysis.ActionCommented},
		"established":                     {aiFixedInputs{}, private, aianalysis.ActionRequested},
	} {
		c.in.host = aiExecHost
		h.useInputs(c.in)
		f := h.findingFor(a, "high")
		if got := ask(f, c.quote); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
		if _, sev, _ := h.findingRow(f); sev != "high" {
			t.Errorf("%s: the severity is %s without a person", name, sev)
		}
	}

	// Known to be exploited: the request says it to the person who decides.
	h.useInputs(aiFixedInputs{host: aiExecHost})
	f := h.findingFor(a, "high")
	if _, err := h.db.ExecContext(t.Context(), `UPDATE findings SET is_in_kev = true WHERE id = $1`, f); err != nil {
		t.Fatal(err)
	}
	if got := ask(f, private); got != aianalysis.ActionRequested {
		t.Fatalf("known exploited: %s", got)
	}
	var reason string
	if err := h.db.QueryRowContext(t.Context(), `SELECT reason FROM finding_severity_requests WHERE finding_id = $1`, f).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(reason, "Please decide with care: the vulnerability is known to be exploited.") || !strings.Contains(reason, "Internal only") {
		t.Errorf("the reason of the request: %q", reason)
	}
}
