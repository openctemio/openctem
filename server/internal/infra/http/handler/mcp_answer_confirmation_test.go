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

// statusConfirmer is fakeConfirmer with the state of one confirmation; with no
// view it is a confirmation this connection does not have.
type statusConfirmer struct {
	*fakeConfirmer
	view *mcpoauthapp.ConfirmationView
}

func (s statusConfirmer) ConfirmationStatus(context.Context, *mcpoauthapp.Principal, string) (*mcpoauthapp.ConfirmationView, error) {
	if s.view == nil {
		return nil, shared.ErrNotFound
	}
	v := *s.view
	return &v, nil
}

const testConfirmURL = "https://openctem.example/mcp/confirm/" + wtConfirmation

func TestAnUnusableConfirmationSaysWhy(t *testing.T) {
	view := func(status mcpoauth.ConfirmationStatus, expired bool) *mcpoauthapp.ConfirmationView {
		return &mcpoauthapp.ConfirmationView{ID: wtConfirmation, Tool: "add_finding_comment", Status: status, Expired: expired,
			ExpiresAt: time.Now().Add(time.Minute), URL: testConfirmURL}
	}
	cases := []struct {
		name              string
		view              *mcpoauthapp.ConfirmationView
		code, state, say  string
		link              bool
		getStatus, getSay string
	}{
		{"not answered", view(mcpoauth.ConfirmationPending, false), "waiting", "waiting",
			"NOT DONE YET. The user has not answered. Ask them to open the page in link.", true, "waiting", "NOT DONE YET."},
		{"refused", view(mcpoauth.ConfirmationDenied, false), "refused", "refused",
			"NOT DONE. The user refused. Do not ask again unless they bring it up.", true, "refused", "NOT DONE. The user refused."},
		{"too late", view(mcpoauth.ConfirmationPending, true), "expired", "nothing_changed",
			"NOT DONE. The user did not answer in time. Nothing was changed.", true, "nothing_changed", "NOT DONE."},
		{"confirmed, not used in time", view(mcpoauth.ConfirmationApproved, true), "expired", "nothing_changed",
			"NOT DONE. The user confirmed, but it was not used in time. Nothing was changed.", true, "nothing_changed", "NOT DONE."},
		{"used", view(mcpoauth.ConfirmationUsed, false), "used", "unknown",
			"This confirmation was already used. Read the current state before you do anything else.", true, "unknown", "This confirmation was already used."},
		{"other arguments", view(mcpoauth.ConfirmationApproved, false), "different_arguments", "nothing_changed",
			"NOT DONE. These arguments differ from what the user confirmed.", true, "waiting", "NOT DONE YET. The user confirmed."},
		{"another connection", nil, "not_confirmed", "nothing_changed",
			"NOT DONE. This confirmation does not belong to this connection. Ask for a new one.", false, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestMCPWithPentest(&fakeFindingReader{finding: makePentestFinding(t)}, &fakePentestReader{})
			comments := &fakeCommenter{}
			h.SetWriteTools(statusConfirmer{&fakeConfirmer{approved: map[string]string{}}, tc.view}, comments)
			perms := everyPerm(h)

			res, _ := wtRequest(t, h, true, perms, callBody("add_finding_comment",
				`{"finding_id":"`+wtFinding+`","content":"triage note","confirmation_id":"`+wtConfirmation+`"}`))["result"].(map[string]any)
			out, text, isErr := answerOf(t, res)
			fault, _ := out["error"].(map[string]any)
			if !isErr || out["state"] != tc.state || out["say"] != tc.say || fault["code"] != tc.code || fault["retryable"] != false || len(comments.added) != 0 {
				t.Fatalf("call: %s", text)
			}
			if out["next"] == nil && tc.state != "unknown" && tc.state != "nothing_changed" {
				t.Errorf("no next step: %s", text)
			}
			if tc.link && out["link"] != testConfirmURL || !tc.link && out["link"] != nil {
				t.Errorf("link: %s", text)
			}

			res, _ = wtRequest(t, h, true, perms, callBody("get_status",
				`{"kind":"confirmation","id":"`+wtConfirmation+`"}`))["result"].(map[string]any)
			out, text, isErr = answerOf(t, res)
			if tc.view == nil {
				if !isErr || strings.Contains(text, "mcp/confirm") {
					t.Errorf("get_status of another connection: %s", text)
				}
				return
			}
			say, _ := out["say"].(string)
			if out["state"] != tc.getStatus || !strings.HasPrefix(say, tc.getSay) || out["link"] != testConfirmURL || len([]rune(say)) > 200 {
				t.Errorf("get_status: %s", text)
			}
		})
	}
}

// tooLongConfirmer refuses every action as too long for the confirmation page.
type tooLongConfirmer struct{ *fakeConfirmer }

func (tooLongConfirmer) RequestConfirmationWith(context.Context, *mcpoauthapp.Principal, string, string, string, *mcpoauthapp.SummaryMessage, mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error) {
	return nil, mcpoauthapp.ErrSummaryTooLong
}

func TestATextTooLongToShowSaysSo(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{finding: makePentestFinding(t)}, &fakePentestReader{})
	comments := &fakeCommenter{}
	h.SetWriteTools(tooLongConfirmer{&fakeConfirmer{approved: map[string]string{}}}, comments)

	res, _ := wtRequest(t, h, true, everyPerm(h), callBody("add_finding_comment",
		`{"finding_id":"`+wtFinding+`","content":"triage note"}`))["result"].(map[string]any)
	out, text, isErr := answerOf(t, res)
	if !isErr || out["state"] != "nothing_changed" || len(comments.added) != 0 ||
		out["say"] != "NOT DONE. The text is too long to show. Shorten it below 12,000 characters." {
		t.Fatalf("%s", text)
	}
}
