package assistant

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// Reading a conversation back. Only references were stored, so every read
// asks again, as the person, for the records an answer used. An answer that
// used something the person can no longer open is not shown, and is not given
// to the model as history either.

// maxMessages is how many messages a conversation shows (the newest ones).
const maxMessages = 200

// Citation is a cited record as shown: its current name and server-built link.
type Citation struct {
	Ref
	Record
	// Row: listed under the answer, with Why as the model's reason.
	Row bool
	Why string
}

// Message is a question or an answer as the person may see it now.
type Message struct {
	ID               string
	Role             assistantdom.Role
	Content          string
	Citations        []Citation
	Steps            []assistantdom.Step
	Status           assistantdom.Status
	UncheckedNumbers bool
	// PartOfData: a result was cut short (a page of more rows, or too long),
	// so the answer covers only part of the data.
	PartOfData bool
	// LeftOut: the lists leave some findings out by default and so did this
	// answer.
	LeftOut bool
	// Hidden is an answer that used records or data the person can no longer
	// open; its text, citations and steps are left out.
	Hidden    bool
	Model     string
	CreatedAt time.Time
	// EarlierNumbers: a reopened answer states numbers of the organization, which
	// are from then and rest on the access the person had then.
	EarlierNumbers bool
	// Counted: a new answer counts against the person's limit.
	Counted bool
	// page is what a question was about, for the next one.
	page string
	// used is every record of the answer; Citations is cut for display.
	used []Citation
	// level is the most sensitive data an answer could be written from.
	level aipolicy.Class
	// NotSentUpTo: a new answer was written without the messages up to this one
	// ("" = with all of them), see ConversationView.
	NotSentUpTo string
}

// show sets the records an answer used and the ones listed under it.
func (m *Message) show(used []Citation) {
	m.used = used
	m.Citations = used[:min(len(used), assistantdom.MaxShownCitations)]
}

// ConversationView is a conversation with its messages, oldest first.
type ConversationView struct {
	Conversation *assistantdom.Conversation
	Messages     []Message
	// NotSentUpTo is the last message that does not go back to the model with the
	// next question, and nothing above it does: it was written from more sensitive
	// data than the organization sends now. The person still reads all of it. ""
	// when everything goes. It follows from the settings, not from the content.
	NotSentUpTo string
}

func toMessage(m *assistantdom.Message) Message {
	return Message{
		ID: m.ID.String(), Role: m.Role, Content: m.Content, page: m.Page, Steps: m.Steps, Status: m.Status,
		UncheckedNumbers: m.UncheckedNumbers, Model: m.Model, CreatedAt: m.CreatedAt,
		PartOfData: slices.ContainsFunc(m.Steps, func(s assistantdom.Step) bool { return s.Part }),
		LeftOut:    slices.ContainsFunc(m.Steps, func(s assistantdom.Step) bool { return s.LeftOut }),
		level:      levelOf(m),
	}
}

// Conversation returns the caller's conversation as they may see it now.
func (s *Service) Conversation(ctx context.Context, c Caller, id string, sess Session) (ConversationView, error) {
	conv, err := s.conversation(ctx, c, id)
	if err != nil {
		return ConversationView{}, err
	}
	stored, err := s.d.Repo.ListMessages(ctx, conv.TenantID, conv.UserID, conv.ID, maxMessages)
	if err != nil {
		return ConversationView{}, err
	}
	msgs, _, err := s.visible(ctx, sess, stored)
	if err != nil {
		return ConversationView{}, err
	}
	for i := range msgs {
		msgs[i].EarlierNumbers = msgs[i].statesNumbers()
	}
	view := ConversationView{Conversation: conv, Messages: msgs}
	if limit, ok := s.limitNow(ctx, c.TenantID); ok {
		if i := cutAt(msgs, limit); i >= 0 {
			view.NotSentUpTo = msgs[i].ID
		}
	}
	return view, nil
}

// statesNumbers reports an answer that shows a number read from the
// organization's data, in its text or as what was counted.
func (m *Message) statesNumbers() bool {
	read, counted := false, false
	for _, s := range m.Steps {
		read = read || (s.Tool != HelpTool && s.Error == "")
		counted = counted || s.Total > 0
	}
	return read && (counted || numberRE.MatchString(citeRE.ReplaceAllString(m.Content, "")))
}

// visible checks stored messages against the person's current rights.
func (s *Service) visible(ctx context.Context, sess Session, stored []*assistantdom.Message) ([]Message, map[Ref]Record, error) {
	var refs []Ref
	have := map[Ref]bool{}
	for _, m := range stored {
		for _, c := range m.Citations {
			if r := (Ref{Type: c.Type, ID: c.ID}); !have[r] {
				have[r] = true
				refs = append(refs, r)
			}
		}
	}
	names, err := s.records(ctx, sess, refs)
	if err != nil {
		return nil, nil, err
	}
	runnable := toolNames(sess.Tools(ctx))
	out := make([]Message, 0, len(stored))
	for _, m := range stored {
		v := toMessage(m)
		if m.Role == assistantdom.RoleAssistant {
			mrefs := make([]Ref, 0, len(m.Citations))
			for _, c := range m.Citations {
				mrefs = append(mrefs, Ref{Type: c.Type, ID: c.ID})
			}
			if !allReadable(mrefs, names) || !stepsAllowed(m.Steps, runnable) {
				out = append(out, Message{ID: v.ID, Role: v.Role, Status: v.Status, CreatedAt: v.CreatedAt, level: v.level, Hidden: true})
				continue
			}
			v.show(citations(m.Citations, names))
		}
		out = append(out, v)
	}
	return out, names, nil
}

// records resolves refs: help pages from the built-in index, a vulnerability
// id by itself (public), everything else as the person.
func (s *Service) records(ctx context.Context, sess Session, refs []Ref) (map[Ref]Record, error) {
	out := make(map[Ref]Record, len(refs))
	var ask []Ref
	for _, r := range refs {
		switch r.Type {
		case RefHelp:
			if rec, ok := s.d.Help.record(r.ID); ok {
				out[r] = rec
			}
		case RefVulnerability:
			if validRef(r) {
				out[r] = Record{Label: r.ID, Href: "/vulnerabilities/" + r.ID}
			}
		default:
			if validRef(r) {
				ask = append(ask, r)
			}
		}
	}
	if len(ask) == 0 {
		return out, nil
	}
	got, err := sess.Records(ctx, ask)
	if err != nil {
		return nil, err
	}
	for r, rec := range got {
		out[r] = rec
	}
	return out, nil
}

// stillReadable reports whether the person may still open every record of
// refs and still run every tool of steps, with the records' names.
func (s *Service) stillReadable(ctx context.Context, sess Session, refs []Ref, steps []assistantdom.Step) (map[Ref]Record, bool, error) {
	names, err := s.records(ctx, sess, refs)
	if err != nil {
		return nil, false, err
	}
	return names, allReadable(refs, names) && stepsAllowed(steps, toolNames(sess.Tools(ctx))), nil
}

// allReadable ignores help pages: a page dropped from a newer index takes
// nothing private with it.
func allReadable(refs []Ref, names map[Ref]Record) bool {
	for _, r := range refs {
		if _, ok := names[r]; !ok && r.Type != RefHelp {
			return false
		}
	}
	return true
}

func toolNames(tools []Tool) map[string]bool {
	out := make(map[string]bool, len(tools)+1)
	for _, t := range tools {
		out[t.Name] = true
	}
	out[HelpTool] = true
	return out
}

// stepsAllowed: a count or a list has no record to check, so the tool that
// produced it must still be one the person may run.
func stepsAllowed(steps []assistantdom.Step, runnable map[string]bool) bool {
	for _, st := range steps {
		if st.Error == "" && !runnable[st.Tool] {
			return false
		}
	}
	return true
}

func citations(stored []assistantdom.Citation, names map[Ref]Record) []Citation {
	out := make([]Citation, 0, len(stored))
	for _, c := range stored {
		r := Ref{Type: c.Type, ID: c.ID}
		if rec, ok := names[r]; ok {
			out = append(out, Citation{Ref: r, Record: rec, Row: c.Row, Why: c.Why})
		}
	}
	return out
}

// earlier is the conversation up to the question: its messages as the person may
// see them now, and the exchanges among them that can be given to the model.
type earlier struct {
	msgs      []Message
	exchanges []exchange
}

// within is what may go to the model with data up to limit: the exchanges after
// the last answer above it, and that answer's id ("" = everything goes).
func (e earlier) within(limit aipolicy.Class) ([]exchange, string) {
	i := cutAt(e.msgs, limit)
	if i < 0 {
		return e.exchanges, ""
	}
	from := slices.IndexFunc(e.exchanges, func(x exchange) bool { return x.at > i })
	if from < 0 {
		from = len(e.exchanges)
	}
	return e.exchanges[from:], e.msgs[i].ID
}

// history is the earlier exchanges, and the records they cite. Refused, failed
// and hidden answers are left out.
func (r *Run) history(ctx context.Context) (earlier, map[Ref]Record, error) {
	stored, err := r.s.d.Repo.ListMessages(ctx, r.conv.TenantID, r.conv.UserID, r.conv.ID, historyMessages)
	if err != nil || len(stored) == 0 {
		return earlier{}, nil, err
	}
	fresh, err := r.sess.Refresh(ctx)
	if err != nil {
		return earlier{}, nil, err
	}
	msgs, names, err := r.s.visible(fresh, r.sess, stored)
	if err != nil {
		return earlier{}, nil, err
	}
	var (
		out   = earlier{msgs: msgs}
		known = map[Ref]Record{}
		ask   string
		page  string
	)
	for i, m := range msgs {
		if m.Role == assistantdom.RoleUser {
			ask, page = m.Content, m.page
			continue
		}
		if ask != "" && m.Status == assistantdom.StatusComplete && !m.Hidden && m.Content != "" {
			out.exchanges = append(out.exchanges, exchange{at: i, page: page, question: clipRunes(ask, historyRunes), answer: clipRunes(m.asText(), historyRunes)})
			for _, c := range m.used {
				known[c.Ref] = names[c.Ref]
			}
		}
		ask = ""
	}
	return out, known, nil
}

// asText is an answer with its rows, for the model to be asked about.
func (m *Message) asText() string {
	var b strings.Builder
	b.WriteString(m.Content)
	for _, c := range m.used {
		if c.Row {
			fmt.Fprintf(&b, "\n- %s [[%s:%s]]: %s", strings.Join(strings.Fields(c.Label), " "), c.Type, c.ID, c.Why)
		}
	}
	return b.String()
}

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
