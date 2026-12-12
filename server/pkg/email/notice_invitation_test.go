package email

import (
	"strings"
	"testing"
)

// A notice that asks the person to accept something (to own an
// organization) is an invitation: it carries the way to answer and says it
// can be ignored. The security advice ("change your password and sign out
// all other sessions") belongs to notices about a change that already
// happened on the account.
func TestSecurityNoticeInvitationForm(t *testing.T) {
	e := NewTemplateEngine()
	base := SecurityNoticeData{UserName: "Linh", Email: "linh@example.com", Subject: "You are invited to own an organization",
		Message: "A platform administrator created the organization.", OccurredAt: "now", AppName: "App"}

	for _, loc := range []string{LocaleEN, LocaleVI} {
		inv := base
		inv.Lang = Lang{Locale: loc}
		inv.Invitation = true
		inv.ActionURL = "https://app.example.com/ownership-invitations"
		inv.ActionLabel = Text(loc, "notice.ownership.action")
		_, body, err := e.Render(TemplateSecurityNotice, inv)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(body, `href="https://app.example.com/ownership-invitations"`) || !strings.Contains(body, inv.ActionLabel) {
			t.Fatalf("%s: the invitation has no button to the page where it is answered:\n%s", loc, body)
		}
		if !strings.Contains(body, Text(loc, "notice.notExpecting")) || !strings.Contains(body, Text(loc, "notice.notExpectingBody")) {
			t.Fatalf("%s: the invitation does not say it can be ignored", loc)
		}
		if strings.Contains(body, Text(loc, "notice.wasntYou")) || strings.Contains(body, Text(loc, "notice.wasntYouBody")) {
			t.Fatalf("%s: an invitation ends with the security advice", loc)
		}

		alert := base
		alert.Lang = Lang{Locale: loc}
		_, body, err = e.Render(TemplateSecurityNotice, alert)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(body, Text(loc, "notice.wasntYouBody")) || strings.Contains(body, Text(loc, "notice.notExpecting")) {
			t.Fatalf("%s: a security notice lost its advice", loc)
		}
		if strings.Contains(body, `class="button"`) {
			t.Fatalf("%s: a notice without an action shows a button", loc)
		}
	}
}

// The button needs both its address and its words, and the address is
// written as an attribute value (escaped), never as markup.
func TestSecurityNoticeActionIsEscapedAndComplete(t *testing.T) {
	e := NewTemplateEngine()
	d := SecurityNoticeData{Email: "a@example.com", Subject: "S", Message: "M", AppName: "App", Lang: Lang{Locale: LocaleEN},
		ActionURL: `https://app.example.com/x?a="><script>alert(1)</script>`, ActionLabel: `<b>Open</b>`}
	_, body, err := e.Render(TemplateSecurityNotice, d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>Open</b>") {
		t.Fatalf("action values reached the page unescaped:\n%s", body)
	}
	d.ActionLabel = ""
	_, body, err = e.Render(TemplateSecurityNotice, d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, `class="button"`) {
		t.Fatal("a button without words was drawn")
	}
}
