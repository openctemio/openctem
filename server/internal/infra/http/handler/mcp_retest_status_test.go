package handler

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type retestStatusAnswer struct {
	Kind    string            `json:"kind"`
	Retests []retestStateDTO  `json:"retests"`
	Left    *int              `json:"left_running"`
	Poll    *int              `json:"poll_after_seconds"`
	Why     map[string]string `json:"why"`
	Next    string            `json:"next"`
}

func statusOfRetests(t *testing.T, h *MCPHandler, ids ...string) (retestStatusAnswer, string) {
	t.Helper()
	args, err := json.Marshal(map[string]any{"kind": "retest", "ids": ids})
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := callTool(t, h, "user-1", allReadScopes, "get_status", string(args))
	var a retestStatusAnswer
	if err := json.Unmarshal([]byte(text), &a); isErr || err != nil || a.Kind != "retest" || a.Left == nil {
		t.Fatalf("%s: %v", text, err)
	}
	return a, text
}

// checkOf is a retest of a finding the person may open; a zero outcome runs.
func checkOf(f *vulnerability.Finding, o retestdom.Outcome, code retestdom.ReasonCode, asked time.Duration) *retestdom.Retest {
	rt := &retestdom.Retest{ID: shared.NewID(), FindingID: f.ID(), Status: retestdom.StatusPending, CreatedAt: time.Now().Add(-asked),
		Reason: "uid=0(root) from the sensor", Target: "https://private.example.com/x"}
	if o != "" {
		at := time.Now()
		rt.Status, rt.Outcome, rt.ReasonCode, rt.CompletedAt = retestdom.StatusCompleted, o, code, &at
	}
	return rt
}

func statusRig(t *testing.T, list ...*retestdom.Retest) (*MCPHandler, *vulnerability.Finding) {
	t.Helper()
	f := makeScannerFinding(t)
	h := newTestMCP(&fakeFindingReader{set: map[shared.ID]*vulnerability.Finding{f.ID(): f}})
	for _, rt := range list {
		rt.FindingID = f.ID()
	}
	h.SetWorkReaders(MCPWorkReaders{Retests: &fakeRetests{list: list}}, "https://openctem.example")
	return h, f
}

// Only a proven fix is fixed. Every other ending says that it is still there
// or that nothing is known, and why.
func TestRetestStatus_EveryEnding(t *testing.T) {
	f := makeScannerFinding(t)
	for _, c := range []struct {
		name        string
		outcome     retestdom.Outcome
		reason      retestdom.ReasonCode
		state, code string
	}{
		{"running", "", "", "running", ""},
		{"fixed", retestdom.OutcomeConfirmedFixed, retestdom.ReasonNotMatched, "fixed", ""},
		{"still there", retestdom.OutcomeStillVulnerable, retestdom.ReasonMatched, "still_there", ""},
		{"still an affected version", retestdom.OutcomeStillVulnerable, retestdom.ReasonVersionStillAffected, "still_there", "version_still_affected"},
		{"at another address", retestdom.OutcomeStillExposedElsewhere, retestdom.ReasonMatchedElsewhere, "still_there", "matched_elsewhere"},
		{"no proof that it looked", retestdom.OutcomeNotReproduced, retestdom.ReasonNoEndpointProof, "could_not_check", "no_endpoint_proof"},
		{"not reached", retestdom.OutcomeInconclusive, retestdom.ReasonUnreachable, "could_not_check", "unreachable"},
		{"timed out", retestdom.OutcomeInconclusive, retestdom.ReasonNoResult, "could_not_check", "no_result"},
		{"without a reason", retestdom.OutcomeInconclusive, "", "could_not_check", "no_verdict"},
		{"a later reason", retestdom.OutcomeInconclusive, "a_new_code", "could_not_check", "a_new_code"},
		{"a later ending", "a_new_outcome", "", "could_not_check", "no_verdict"},
	} {
		rt := checkOf(f, c.outcome, c.reason, time.Minute)
		h, seen := statusRig(t, rt)
		a, text := statusOfRetests(t, h, rt.ID.String())
		if len(a.Retests) != 1 {
			t.Fatalf("%s: %s", c.name, text)
		}
		got := a.Retests[0]
		if got.State != c.state || got.Code != c.code || got.FindingID != seen.ID().String() || got.FindingStatus != string(seen.Status()) {
			t.Errorf("%s: %s", c.name, text)
		}
		if (c.code != "") != (a.Why[c.code] != "") {
			t.Errorf("%s: the reason is not said in words: %s", c.name, text)
		}
		runs := c.state == "running"
		if (*a.Left == 1) != runs || (a.Poll != nil) != runs || (got.FinishedAt == nil) != runs {
			t.Errorf("%s: a time to ask again only while it runs: %s", c.name, text)
		}
		if strings.Contains(a.Next, "waits for a person") != (c.state == "fixed") {
			t.Errorf("%s: a proven fix of an open finding waits for a person: %s", c.name, text)
		}
	}
}

// A minute between two questions, five once the newest has run for ten.
func TestRetestStatus_WhenToAskAgain(t *testing.T) {
	f := makeScannerFinding(t)
	young, old := checkOf(f, "", "", 2*time.Minute), checkOf(f, "", "", 11*time.Minute)
	done := checkOf(f, retestdom.OutcomeStillVulnerable, retestdom.ReasonMatched, time.Second)
	h, _ := statusRig(t, young, old, done)
	for _, c := range []struct {
		ids  []string
		left int
		poll int
	}{
		{[]string{young.ID.String(), old.ID.String(), done.ID.String()}, 2, 60},
		{[]string{old.ID.String(), done.ID.String()}, 1, 300},
	} {
		if a, text := statusOfRetests(t, h, c.ids...); *a.Left != c.left || a.Poll == nil || *a.Poll != c.poll {
			t.Errorf("%s", text)
		}
	}
}

// A check of a finding out of sight answers as one that does not exist.
func TestRetestStatus_NotFoundSaysNothing(t *testing.T) {
	f := makeScannerFinding(t)
	mine := checkOf(f, "", "", time.Minute)
	h, _ := statusRig(t, mine)
	hidden := checkOf(makeScannerFinding(t), retestdom.OutcomeStillVulnerable, retestdom.ReasonMatched, time.Minute)
	h.work.Retests.(*fakeRetests).list = append(h.work.Retests.(*fakeRetests).list, hidden)
	a, text := statusOfRetests(t, h, hidden.ID.String(), mine.ID.String(), shared.NewID().String(), mine.ID.String())
	if len(a.Retests) != 3 || a.Retests[1].State != "running" {
		t.Fatalf("%s", text)
	}
	for _, i := range []int{0, 2} {
		got := a.Retests[i]
		if got.ID = ""; got != (retestStateDTO{State: "not_found"}) {
			t.Errorf("says more than not_found: %+v", got)
		}
	}
}

// What a sensor wrote stays here.
func TestRetestStatus_SendsNoSensorText(t *testing.T) {
	rt := checkOf(makeScannerFinding(t), retestdom.OutcomeInconclusive, retestdom.ReasonBlocked, time.Minute)
	h, _ := statusRig(t, rt)
	if _, text := statusOfRetests(t, h, rt.ID.String()); strings.Contains(text, "uid=0") || strings.Contains(text, "private.example.com") {
		t.Errorf("%s", text)
	}
}

func TestRetestStatus_Arguments(t *testing.T) {
	h, _ := statusRig(t)
	id := shared.NewID().String()
	many, _ := json.Marshal(slices.Repeat([]string{id}, 51))
	for _, c := range []struct{ name, args, says string }{
		{"no ids", `{"kind":"retest"}`, "1 to 50"},
		{"an empty list", `{"kind":"retest","ids":[]}`, "1 to 50"},
		{"too many", `{"kind":"retest","ids":` + string(many) + `}`, "50"},
		{"not an id", `{"kind":"retest","ids":["' OR 1=1"]}`, "UUID"},
		{"one id", `{"kind":"retest","id":"` + id + `"}`, "takes ids"},
		{"a list for a request", `{"kind":"request","ids":["` + id + `"]}`, "one id"},
		{"no id for a request", `{"kind":"request"}`, "id is required"},
		{"another kind", `{"kind":"finding","id":"` + id + `"}`, "retest"},
	} {
		if text, isErr := callTool(t, h, "user-1", allReadScopes, "get_status", c.args); !isErr || !strings.Contains(text, c.says) {
			t.Errorf("%s: %s", c.name, text)
		}
	}
}

// Whoever asked for a check is told where its result comes, also when the
// check was started before; a check that did not start has none.
func TestRequestRetest_SaysWhereToAsk(t *testing.T) {
	said := func(records ...ChangeResult) string {
		out := map[string]any{}
		tellRetest(out, &ActResult{Outcome: outcomePartly, Records: records})
		s, _ := out[answerNext].(string)
		return s
	}
	started := ChangeResult{ID: "a", Outcome: outcomeDone, Created: "r-1"}
	running := ChangeResult{ID: "b", Outcome: outcomeLeftOut, Code: retestRunning, Created: "r-2"}
	refused := ChangeResult{ID: "c", Outcome: outcomeLeftOut, Code: retestNoSensor}
	for name, next := range map[string]string{"started": said(started), "running already": said(running)} {
		if !strings.Contains(next, "get_status") || !strings.Contains(next, "kind retest") || strings.Contains(next, "Do not wait") {
			t.Errorf("%s: %q", name, next)
		}
	}
	if next := said(refused); strings.Contains(next, "get_status") {
		t.Errorf("nothing to ask about: %q", next)
	}
}

func TestRetestEndWhyHasPlainWords(t *testing.T) {
	for code, text := range retestEndWhy {
		if !resultCode.MatchString(string(code)) || text == "" || strings.ContainsAny(text, "/<>{}") {
			t.Errorf("%s: %q", code, text)
		}
	}
}
