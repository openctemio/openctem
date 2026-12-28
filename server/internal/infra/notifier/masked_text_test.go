package notifier

import (
	"context"
	"html"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Every text of a message is masked before it is cut and sent; the message's
// own link stays as it is.
func TestCleaningClient_MasksCredentials(t *testing.T) {
	body := "Zq7Rk2Vw9Xb4Nc6Mt8Yp3Ls5"
	s := "found gh" + "p_" + body + " in it"
	atCut := strings.Repeat("a", maxNotificationTitleRunes-20) + " gh" + "p_" + body
	link := "https://app.openctem.test/x?token=" + body
	rec := &recordingClient{}
	card := notifymsg.Card{Headline: s, What: s, Description: s, Custom: []string{s}, Action: notifymsg.Action{Label: "Open", URL: link}}
	if _, err := (cleaningClient{Client: rec}).Send(context.Background(), Message{
		Title: atCut, Body: s, Fields: map[string]string{"k": s}, FooterText: s,
		Attachments: []Attachment{{Title: s, Text: s}}, URL: link, Card: &card,
	}); err != nil {
		t.Fatal(err)
	}
	got := rec.got
	for where, v := range map[string]string{"title": got.Title, "body": got.Body, "field": got.Fields["k"], "footer": got.FooterText,
		"attachment title": got.Attachments[0].Title, "attachment": got.Attachments[0].Text,
		"card headline": got.Card.Headline, "card": got.Card.Text()} {
		if strings.Contains(v, body[:8]) {
			t.Errorf("%s: a credential left: %q", where, v)
		}
	}
	if !strings.HasPrefix(got.Body, "found ") || !strings.HasSuffix(got.Body, " in it") {
		t.Errorf("text around it lost: %q", got.Body)
	}
	if got.URL != link || got.Card.Action.URL != link {
		t.Errorf("the message's own link changed: %q, %q", got.URL, got.Card.Action.URL)
	}
}

// Text that arrives in a value is never read by the e-mail's template.
func TestEmail_ValuesAreNotTemplates(t *testing.T) {
	c := &EmailClient{}
	for _, s := range []string{"{{ finding.url }}", "{{.Severity}}", "{severity}", "${HOME}", "<%= 7*7 %>", "#{7*7}"} {
		msg := Message{Title: "T " + s, Body: "B " + s, Severity: SeverityHigh, Fields: map[string]string{"k": "F " + s}}
		out, err := c.buildHTMLEmail(msg)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"T " + s, "B " + s, "F " + s} {
			if !strings.Contains(html.UnescapeString(out), want) {
				t.Errorf("%q is not in the HTML part as text", want)
			}
			if !strings.Contains(c.buildTextEmail(msg), want) {
				t.Errorf("%q is not in the text part", want)
			}
		}
	}
}
