package handler

import (
	"context"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A confirmation that cannot be used says which of the reasons it is, and what
// to do next.

func TestAConfirmationWithoutAResultSaysWhy(t *testing.T) {
	long := time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name             string
		set              func(*mcpoauthapp.ConfirmationView)
		args             string
		code, state, say string
		// ofStatus is the state get_status gives, where it is another one.
		ofStatus string
	}{
		{"not answered", func(*mcpoauthapp.ConfirmationView) {}, "", "waiting", "waiting",
			"NOT DONE YET. The user has not answered. Ask them to open the page in link.", ""},
		{"being made", func(v *mcpoauthapp.ConfirmationView) { v.Status, v.DecidedAt = mcpoauth.ConfirmationUsed, time.Now() }, "", "waiting", "waiting",
			"NOT DONE YET. The user confirmed and the change is being made.", ""},
		{"refused", func(v *mcpoauthapp.ConfirmationView) { v.Status = mcpoauth.ConfirmationDenied }, "", "refused", "refused",
			"NOT DONE. The user refused. Do not ask again unless they bring it up.", ""},
		{"too late", func(v *mcpoauthapp.ConfirmationView) { v.Expired = true }, "", "expired", "nothing_changed",
			"NOT DONE. The user did not answer in time. Nothing was changed.", ""},
		{"stopped in between", func(v *mcpoauthapp.ConfirmationView) { v.Status, v.DecidedAt = mcpoauth.ConfirmationUsed, long }, "", "outcome_unknown", "unknown",
			"This may be done already. Read the current state before you try again.", ""},
		{"other arguments", func(*mcpoauthapp.ConfirmationView) {}, "another text", "different_arguments", "nothing_changed",
			"NOT DONE. These arguments differ from what the user was asked.", "waiting"},
		{"another connection", func(v *mcpoauthapp.ConfirmationView) { v.GrantID = shared.MustIDFromString(wtOtherGrant) }, "", "not_confirmed", "nothing_changed",
			"NOT DONE. This confirmation does not belong to this connection. Ask for a new one.", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestMCPWithPentest(&fakeFindingReader{finding: makePentestFinding(t)}, &fakePentestReader{})
			comments, conf := &fakeCommenter{}, &fakeConfirmer{}
			h.SetWriteTools(conf, comments)
			call := func(tool, args string) (map[string]any, string, bool) {
				res, _ := wtAsking(t, h, everyPerm(h), callBody(tool, args))["result"].(map[string]any)
				return answerOf(t, res)
			}
			if _, text, isErr := call("add_finding_comment", `{"finding_id":"`+wtFinding+`","content":"triage note"}`); isErr || conf.last == "" {
				t.Fatal(text)
			}
			tc.set(conf.rows[conf.last])
			content := "triage note"
			if tc.args != "" {
				content = tc.args
			}
			page := conf.ConfirmationPage("", conf.last)

			out, text, isErr := call("add_finding_comment", `{"finding_id":"`+wtFinding+`","content":"`+content+`","confirmation_id":"`+conf.last+`"}`)
			fault, _ := out["error"].(map[string]any)
			if !isErr || out["state"] != tc.state || out["say"] != tc.say || fault["code"] != tc.code || fault["retryable"] != (tc.code == "waiting") ||
				out["next"] == nil || !strings.HasPrefix(text, `{"state":`) || len(comments.added) != 0 {
				t.Fatalf("call: %s", text)
			}
			known := tc.code != "not_confirmed"
			if known != (out["link"] == page) || strings.Contains(text, "mcp/confirm") != known {
				t.Errorf("link: %s", text)
			}

			out, text, isErr = call("get_status", `{"kind":"confirmation","id":"`+conf.last+`"}`)
			if !known {
				if !isErr || strings.Contains(text, "mcp/confirm") {
					t.Errorf("get_status of another connection: %s", text)
				}
				return
			}
			want := tc.state
			if tc.ofStatus != "" {
				want = tc.ofStatus
			}
			if say, _ := out["say"].(string); out["state"] != want || (tc.ofStatus == "" && say != tc.say) || out["link"] != page {
				t.Errorf("get_status: %s", text)
			}
		})
	}
}

// tooLongConfirmer refuses every action as too long for the confirmation page.
type tooLongConfirmer struct{ *fakeConfirmer }

func (tooLongConfirmer) RequestConfirmation(context.Context, mcpoauthapp.Origin, mcpoauthapp.Proposal, mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error) {
	return nil, mcpoauthapp.ErrSummaryTooLong
}

func TestATextTooLongToShowSaysSo(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{finding: makePentestFinding(t)}, &fakePentestReader{})
	comments := &fakeCommenter{}
	h.SetWriteTools(tooLongConfirmer{&fakeConfirmer{}}, comments)

	res, _ := wtAsking(t, h, everyPerm(h), callBody("add_finding_comment",
		`{"finding_id":"`+wtFinding+`","content":"triage note"}`))["result"].(map[string]any)
	out, text, isErr := answerOf(t, res)
	if !isErr || out["state"] != "nothing_changed" || len(comments.added) != 0 ||
		out["say"] != "NOT DONE. The text is too long to show. Shorten it below 12,000 characters." {
		t.Fatalf("%s", text)
	}
}
