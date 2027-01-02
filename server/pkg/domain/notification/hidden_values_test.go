package notification

import (
	"reflect"
	"testing"
)

// A notice can quote what a scanner said. It goes to the web, to mail and to
// chat, so the values are hidden when it is made.
func TestNewNotification_HidesQuotedValues(t *testing.T) {
	const said, shown = `Found setPassword("sunflower") here`, `Found setPassword("[REDACTED]") here`
	msg := Lines("finding.digest", []*Message{Msg("finding.new", "message", said)}, "message", said, "count", 3, "names", []string{said}, "action", Msg("finding.open", "title", said))
	n := NewNotification(NotificationParams{Title: said, Body: said, Message: msg})
	if n.Title() != shown || n.Body() != shown {
		t.Errorf("got %q and %q", n.Title(), n.Body())
	}
	want := map[string]any{"message": shown, "count": 3, "names": []string{shown},
		"action": &Message{Code: "finding.open", Params: map[string]any{"title": shown}},
		"lines":  []Message{{Code: "finding.new", Params: map[string]any{"message": shown}}}}
	if got := n.Message().Params; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if msg.Params["message"] != said {
		t.Error("the message of the caller changed")
	}
}
