package tenant

import (
	"context"
	"fmt"
	"strings"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// resourceIntegrationChange is the resource type of an integration
// destination notice; its resource id is the person who made the change, so
// one person's changes within the window are one notice and another person's
// are their own.
const resourceIntegrationChange = "integration_destination_change"

// maxIntegrationNameRunes bounds the integration name shown in a notice.
const maxIntegrationNameRunes = 100

// destEntry is one integration in a destination notice.
type destEntry struct {
	ID    string
	Name  string
	Host  string // "" when no host can be shown
	Added bool   // the integration was added (and not only changed) in the window
}

// NotifyIntegrationDestination tells the organization's other active owners
// and administrators, in-app, that an integration was added (change
// "added") or now sends somewhere else (anything else). host is the new
// destination's host only; a value that is not a plain host name is not shown.
// The notice goes to each person's own notifications, so it never depends on
// the channel that was changed. Changes by the same person within
// notification.CoalesceWindow are one notice that names each integration and
// its last host. Best effort: a failure is logged without anything about the
// destination.
func (s *TenantService) NotifyIntegrationDestination(ctx context.Context, tenantID shared.ID, actorID, change, integrationID, integrationName, provider, host string) {
	name := safetext.SingleLine(integrationName, maxIntegrationNameRunes)
	if name == "" {
		name = provider
	}
	who, named := s.actorName(ctx, actorID)
	e := destEntry{
		ID: safetext.SingleLine(integrationID, 64), Name: name,
		Host: safetext.PlainHost(host), Added: change == destAdded,
	}
	title, body := destinationText(who, []destEntry{e}, 0)
	notice := adminNotice{
		Type: notificationdom.TypeSystemAlert, ResourceType: resourceIntegrationChange,
		URL: "/settings/integrations", Except: actorID, ListMerge: mergeDestinationNotice,
	}
	if uid, err := shared.IDFromString(actorID); err == nil && e.ID != "" {
		notice.ResourceID = &uid
	}
	s.notifyAdminsAboutMsg(ctx, tenantID, notice,
		destinationMessage(actorParam(named), []destEntry{e}, 0), title, body, notificationdom.SeverityHigh)
}

// destinationText is the English title and body of a notice for entries.
func destinationText(who string, entries []destEntry, more int) (title, body string) {
	if len(entries) == 1 && more == 0 {
		e := entries[0]
		verb := "changed"
		if e.Added {
			verb = destAdded
		}
		title = fmt.Sprintf("Destination %s: %s", verb, e.Name)
		switch {
		case e.Host != "" && e.Added:
			body = fmt.Sprintf("%s added %q, which sends to %s.", who, e.Name, e.Host)
		case e.Host != "":
			body = fmt.Sprintf("%s changed where %q sends data: %s.", who, e.Name, e.Host)
		case e.Added:
			body = fmt.Sprintf("%s added %q. The destination is not shown here.", who, e.Name)
		default:
			body = fmt.Sprintf("%s changed where %q sends data. The destination is not shown here.", who, e.Name)
		}
		return title, body
	}
	title = "Destinations changed"
	body = who + " changed where these send data:"
	for _, e := range entries {
		line := e.Name
		if e.Added {
			line += " (added)"
		}
		if e.Host != "" {
			line += ": " + e.Host
		}
		body += "\n- " + line
	}
	if more > 0 {
		body += fmt.Sprintf("\nand %d more", more)
	}
	return title, body
}

// destinationMessage is the language-neutral form: the single-entry message,
// or a digest of one line per entry (and how many more there are).
func destinationMessage(who any, entries []destEntry, more int) *notificationdom.Message {
	return destinationMessageIDs(who, entries, more, nil)
}

func destinationMessageIDs(who any, entries []destEntry, more int, moreIDs []string) *notificationdom.Message {
	if len(entries) == 1 && more == 0 {
		e := entries[0]
		code := "integration.destination.changed"
		if e.Added {
			code = "integration.destination.added"
		}
		kv := []any{paramWho, who, "integration", e.Name, "integration_id", e.ID}
		if e.Host != "" {
			kv = append(kv, "host", e.Host)
		} else {
			code += "_nohost"
		}
		return notificationdom.Msg(code, kv...)
	}
	lines := make([]*notificationdom.Message, 0, len(entries))
	for _, e := range entries {
		kind := "changed"
		if e.Added {
			kind = destAdded
		}
		kv := []any{"integration_id", e.ID, "integration", e.Name}
		code := "integration.destination.line." + kind
		if e.Host != "" {
			kv = append(kv, "host", e.Host)
		} else {
			code += "_nohost"
		}
		lines = append(lines, notificationdom.Msg(code, kv...))
	}
	code, kv := "integration.destination.digest", []any{paramWho, who}
	if more > 0 {
		code = "integration.destination.digest_more"
		kv = append(kv, "more", more)
		if len(moreIDs) > 0 {
			// One string: the web renders a list value only when it is a list
			// of messages.
			kv = append(kv, "more_ids", strings.Join(moreIDs, ","))
		}
	}
	return notificationdom.Lines(code, lines, kv...)
}

// maxDestinationMoreIDs bounds the ids kept of the integrations beyond the
// listed ones (to count a repeat once); past it a repeat counts again.
const maxDestinationMoreIDs = 100

// destState is the content of a destination notice.
type destState struct {
	entries   []destEntry
	moreIDs   []string
	moreExtra int
}

func (d *destState) more() int { return len(d.moreIDs) + d.moreExtra }

func (d *destState) countMore(id string) {
	for _, m := range d.moreIDs {
		if m == id {
			return
		}
	}
	if len(d.moreIDs) < maxDestinationMoreIDs {
		d.moreIDs = append(d.moreIDs, id)
		return
	}
	d.moreExtra++
}

// apply folds one integration's change into the state: the same integration
// keeps one entry with its last host, and stays "added" when it was added in
// the window; a new one is listed up to the limit and counted after it.
func (d *destState) apply(e destEntry) {
	for i := range d.entries {
		if d.entries[i].ID == e.ID {
			d.entries[i].Name, d.entries[i].Host = e.Name, e.Host
			d.entries[i].Added = d.entries[i].Added || e.Added
			return
		}
	}
	for _, m := range d.moreIDs {
		if m == e.ID {
			return
		}
	}
	if len(d.entries) < maxDestinationLines {
		d.entries = append(d.entries, e)
		return
	}
	d.countMore(e.ID)
}

// destStateOf reads the stored message back (nil or another kind: empty).
func destStateOf(m *notificationdom.Message) destState {
	var d destState
	if m == nil {
		return d
	}
	str := func(p map[string]any, k string) string { v, _ := p[k].(string); return v }
	switch {
	case strings.HasPrefix(m.Code, "integration.destination.changed"), strings.HasPrefix(m.Code, "integration.destination.added"):
		d.entries = append(d.entries, destEntry{ID: str(m.Params, "integration_id"), Name: str(m.Params, "integration"),
			Host: str(m.Params, "host"), Added: strings.HasPrefix(m.Code, "integration.destination.added")})
	case strings.HasPrefix(m.Code, "integration.destination.digest"):
		raw, _ := m.Params["lines"].([]any)
		if raw == nil {
			if ls, ok := m.Params["lines"].([]notificationdom.Message); ok {
				for _, l := range ls {
					raw = append(raw, map[string]any{"code": l.Code, "params": l.Params})
				}
			}
		}
		for _, l := range raw {
			lm, _ := l.(map[string]any)
			p, _ := lm["params"].(map[string]any)
			code, _ := lm["code"].(string)
			d.entries = append(d.entries, destEntry{ID: str(p, "integration_id"), Name: str(p, "integration"),
				Host: str(p, "host"), Added: strings.HasPrefix(code, "integration.destination.line.added")})
		}
		if ids := str(m.Params, "more_ids"); ids != "" {
			d.moreIDs = strings.Split(ids, ",")
		}
		total, _ := m.Params["more"].(float64)
		if n, ok := m.Params["more"].(int); ok {
			total = float64(n)
		}
		if extra := int(total) - len(d.moreIDs); extra > 0 {
			d.moreExtra = extra
		}
	}
	return d
}

// build is the message with its English title and body; when the values
// would not fit what a message may store, the last listed entries move to
// the count, so none is dropped without being counted.
func (d destState) build(who any, whoText string) (*notificationdom.Message, string, string) {
	for {
		m := destinationMessageIDs(who, d.entries, d.more(), d.moreIDs)
		if m.Validate() == nil || len(d.entries) <= 1 {
			title, body := destinationText(whoText, d.entries, d.more())
			return m, title, body
		}
		last := d.entries[len(d.entries)-1]
		d.entries = d.entries[:len(d.entries)-1]
		d.countMore(last.ID)
	}
}

// mergeDestinationNotice folds a new notice (one integration) into the
// person's unread notice of the same kind.
func mergeDestinationNotice(existing, incoming *notificationdom.Message) (*notificationdom.Message, string, string, error) {
	in := destStateOf(incoming)
	if incoming == nil || len(in.entries) != 1 {
		return nil, "", "", fmt.Errorf("destination notice: expected one entry")
	}
	who := incoming.Params[paramWho]
	whoText := someAdministrator
	if s, ok := who.(string); ok {
		whoText = s
	}
	st := destStateOf(existing)
	st.apply(in.entries[0])
	m, title, body := st.build(who, whoText)
	return m, title, body, nil
}

// maxDestinationLines is how many integrations one notice lists.
const maxDestinationLines = 20

const (
	destAdded = "added"
	paramWho  = "who"
)
