package outbox

import "testing"

// An entry goes to mail, chat and webhooks: the values it quotes are hidden when
// it is made, whoever makes it.
func TestNewOutbox_HidesQuotedValues(t *testing.T) {
	const said, shown = `Found setPassword("sunflower") here`, `Found setPassword("[REDACTED]") here`
	meta := map[string]any{"finding_title": said, "count": 2}
	o := NewOutbox(OutboxParams{Title: said, Body: said, Metadata: meta})
	if o.Title() != shown || o.Body() != shown || o.Metadata()["finding_title"] != shown || o.Metadata()["count"] != 2 {
		t.Errorf("got %q, %q and %v", o.Title(), o.Body(), o.Metadata())
	}
	if meta["finding_title"] != said {
		t.Error("the values of the caller changed")
	}
}
