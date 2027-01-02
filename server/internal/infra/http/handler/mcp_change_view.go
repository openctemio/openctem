package handler

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The one description of a change that waits for a person (docs/specs/agent-tools.md).
// Every tool that changes something fills it in prepare; one card shows it, on
// our page and in our chat. The server works out everything in it. What the
// AI wrote is Text, and the names of records are data.

// changeViewCode is the message code of a ChangeView; its only value is view.
const (
	changeViewCode  = "mcp.change"
	changeViewParam = "view"
)

const (
	// maxChangeExamples is how many records a card names before "See all".
	maxChangeExamples = 10
	// maxChangeRecords is how many records one press covers.
	maxChangeRecords = 200
	maxChangeOld     = 6
	maxChangeName    = 240
)

// ChangeView describes one change before it is made.
type ChangeView struct {
	// Act says what is done, one of changeActs.
	Act string `json:"act"`
	// Kind is the kind of record, one of changeKinds.
	Kind string `json:"kind"`
	// Count is how many records change. IDs are exactly these, at most 200:
	// "See all" reads them with the person's own rights.
	Count      int            `json:"count"`
	IDs        []string       `json:"ids,omitempty"`
	BySeverity map[string]int `json:"by_severity,omitempty"`
	// Examples are at most ten of the records, the worst first, and every
	// record of changeActPairs.
	Examples []ChangeRecord `json:"examples,omitempty"`
	// ByRecord: each record has its own values. The page lists every record
	// from the items, and the person picks which to confirm.
	ByRecord bool `json:"by_record,omitempty"`
	// Fields are what is set, the same for every record.
	Fields []ChangeField `json:"fields,omitempty"`
	// Asks is how many of Count become a request that a second person decides.
	Asks int `json:"asks,omitempty"`
	// LeftOut are records the caller named that stay as they are. One the
	// person may not open is only counted, under not_found.
	LeftOut []ChangeCount `json:"left_out,omitempty"`
	// Lost is what nobody can bring back.
	Lost []ChangeCount `json:"lost,omitempty"`
	// Follows are what else happens: checks, tickets, automations, a scan.
	Follows []string `json:"follows,omitempty"`
	// Undo says whether it can be taken back: yes, days (UndoDays) or no.
	Undo     string `json:"undo"`
	UndoDays int    `json:"undo_days,omitempty"`
	// SendsTo names who receives data outside the platform.
	SendsTo []ChangeReceiver `json:"sends_to,omitempty"`
	// SignInAgain: the press needs a fresh sign-in.
	SignInAgain bool `json:"sign_in_again,omitempty"`
	// Instead is an act the card offers first, for a loss nobody can repair.
	Instead string `json:"instead,omitempty"`
	// Filter opens the list on such records: its own query string. The list
	// shows what matches when it opens, so it does not stand for IDs.
	Filter string `json:"filter,omitempty"`
	// Text is what the AI wrote, shown whole and as its own.
	Text string `json:"text,omitempty"`
}

// Change is what plan answers: the card, and every record with its values
// before and after, for the result and for taking it back.
type Change struct {
	View  ChangeView
	Items []ChangeItem
	// Left names the records of View.LeftOut for the application, which
	// named them itself.
	Left []ChangeResult
	// SignIn is the sign-in rule that these records need, besides signIn of
	// the tool; "": none.
	SignIn stepup.Tier
}

// ChangeItem is one record of a change. Values are data, never sentences.
type ChangeItem struct {
	// ID is the record's; a record that is created has a name of its own
	// here, such as "new".
	ID string `json:"id"`
	// Name and Severity are for the list of all records.
	Name     string `json:"name,omitempty"`
	Severity string `json:"severity,omitempty"`
	// Asks: this one becomes a request that a second person decides.
	Asks   bool          `json:"asks,omitempty"`
	Fields []ChangeField `json:"fields,omitempty"`
	// Careful says why the record starts unticked: critical or exploited.
	Careful string `json:"careful,omitempty"`
}

// ChangeRecord is one record of a change.
type ChangeRecord struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity,omitempty"`
	// Place is where on its asset the record is, Status its status, both of a
	// finding in a pair.
	Place  string `json:"place,omitempty"`
	Status string `json:"status,omitempty"`
	// Fields are values of this record alone. Then every record of the change
	// must be an example.
	Fields []ChangeField `json:"fields,omitempty"`
	// Into is the record this one is folded into, shown beside it. Every
	// record of changeActPairs has one, and no record of another act.
	Into *ChangeRecord `json:"into,omitempty"`
}

// ChangeField is one value that is set.
type ChangeField struct {
	// Name is one of changeFieldNames, Type one of changeFieldTypes.
	Name string `json:"name"`
	Type string `json:"type"`
	// Old are the values there now, grouped: "4 with nobody, 1 with An".
	Old []ChangeValue `json:"old,omitempty"`
	// OldMore is how many records have another value than the ones in Old.
	OldMore int         `json:"old_more,omitempty"`
	New     ChangeValue `json:"new"`
	// Editable: the person may correct it before the press. Choices are the
	// values allowed then, empty where the field has a picker of its own.
	Editable bool          `json:"editable,omitempty"`
	Choices  []ChangeValue `json:"choices,omitempty"`
}

// ChangeValue is a value and its name; Empty is "nothing".
type ChangeValue struct {
	Value string `json:"value,omitempty"`
	Label string `json:"label,omitempty"`
	Empty bool   `json:"empty,omitempty"`
	// Values is a value that is a list: tags, targets, recipients.
	Values []string `json:"values,omitempty"`
	// Count is how many records have it, among old values.
	Count int `json:"count,omitempty"`
}

// ChangeCount is a reason or a thing, and how many.
type ChangeCount struct {
	What  string `json:"what"`
	Count int    `json:"count"`
}

// ChangeReceiver is somebody data goes to.
type ChangeReceiver struct {
	Name string `json:"name"`
	// Outside: not a member of the organization.
	Outside bool `json:"outside,omitempty"`
}

// The values of ChangeView.Undo.
const (
	undoYes  = "yes"
	undoDays = "days"
	undoNo   = "no"
)

// changeActs is every act a card can show. The web has a sentence for each
// (TestChangeActsHaveWords); a card with another act cannot be confirmed.
var changeActs = strings.Fields(`finding.status finding.assign finding.tags finding.duplicate finding.reopen finding.dismiss finding.update finding.create
	finding.delete finding.reviewer finding.severity finding.undo finding.retest finding.import task.create task.update task.split task.merge
	task.campaign ticket.create asset.update asset.not_ours asset.retire asset.merge asset.delete asset.import
	asset.discovered scope.request plan.save threat.answer scan.run scan.create scan.update scan.stop scan.delete
	validation.run pentest.retest pentest.checklist pentest.submit pentest.attach report.create report.schedule export.create
	ai.work`)

// exampleLimit is how many records a card of kind may name.
func exampleLimit(kind string) int {
	if kind == changeKindTask {
		return maxSavedTasks
	}
	return maxChangeExamples
}

// changeActPairs is the act that folds each record into another.
const changeActPairs = "finding.duplicate"

// changeFieldNames is every value a card can say is set.
var changeFieldNames = strings.Fields(`status severity assignee group reviewer tags tags_added tags_removed duplicate_of reason due_date priority title
	description asset owner criticality environment not_ours lifecycle merge_into target targets profile schedule checks findings findings_removed
	sensor campaign answer evidence file format recipients every connection name note work until`)

// changeKindFinding is the only kind whose records a card loads by their ids.
// A task card names every task with its values, up to the tasks of one call.
const (
	changeKindFinding = "finding"
	changeKindTask    = "task"
)

// actSeverity is the act of a severity change, and of its undo.
const actSeverity = "finding.severity"

// changeKinds is every kind of record.
var changeKinds = strings.Fields(`finding task asset scan ticket request retest report schedule file plan answer check ai_run record`)

// changeCounts is everything a card can count as left out or lost.
var changeCounts = strings.Fields(`not_found no_change not_allowed not_yours closed campaign too_many duplicate pending_request no_target in_task has_ticket refused_tasks findings comments
	evidence history results assets tasks tickets files schedules reason_needed changed_meanwhile not_chosen`)

// changeSeverities are the severities a card counts.
var changeSeverities = strings.Fields(`critical high medium low info none`)

// changeFieldTypes say how a value is shown and corrected.
var changeFieldTypes = strings.Fields(`text person group status severity date tags reason choice number`)

// changeFollows is every consequence a card can name.
var changeFollows = strings.Fields(`checks closes tickets automations scan notifies ai_budget moves`)

// message is what the record of a proposal keeps: the English text and the
// view. A view that says too little for a person to decide is refused.
func (v ChangeView) message() (string, *mcpoauthapp.SummaryMessage, error) {
	if err := v.check(); err != nil {
		return "", nil, err
	}
	v = v.cleaned()
	raw, err := json.Marshal(v)
	if err != nil {
		return "", nil, err
	}
	var view map[string]any
	if err := json.Unmarshal(raw, &view); err != nil {
		return "", nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d %s", v.Act, v.Count, v.Kind)
	for _, f := range v.Fields {
		fmt.Fprintf(&b, "\n%s: %s", f.Name, f.New.text())
	}
	for _, l := range v.Lost {
		fmt.Fprintf(&b, "\nLost for good: %d %s", l.Count, l.What)
	}
	if v.Text != "" {
		b.WriteString("\n\n" + v.Text)
	}
	return b.String(), &mcpoauthapp.SummaryMessage{Code: changeViewCode, Params: map[string]any{changeViewParam: view}, Pairs: v.Act == changeActPairs}, nil
}

func (v ChangeValue) text() string {
	switch {
	case v.Empty:
		return "nothing"
	case v.Label != "":
		return v.Label
	case len(v.Values) > 0:
		return strings.Join(v.Values, ", ")
	}
	return v.Value
}

// addCounts adds b to a, in the order of changeCounts.
func addCounts(a, b []ChangeCount) []ChangeCount {
	n := map[string]int{}
	for _, c := range slices.Concat(a, b) {
		n[c.What] += c.Count
	}
	var out []ChangeCount
	for _, what := range changeCounts {
		if n[what] > 0 {
			out = append(out, ChangeCount{What: what, Count: n[what]})
			delete(n, what)
		}
	}
	for what, count := range n { // check refuses it
		out = append(out, ChangeCount{What: what, Count: count})
	}
	return out
}

// check: the records of the card and those of the change are the same.
func (c Change) check() error {
	ids := itemIDs(c.Items)
	seen := map[string]bool{}
	for i, id := range ids {
		if id == "" || seen[id] || (len(c.View.IDs) > 0 && !slices.Contains(c.View.IDs, id)) {
			return fmt.Errorf("%w: the change cannot be shown to the person who confirms it: a record is not on the card", shared.ErrValidation)
		}
		seen[id] = true
		c.Items[i].Name = safetext.SingleLine(c.Items[i].Name, maxChangeName)
		if c.View.ByRecord && len(c.Items[i].Fields) == 0 {
			return fmt.Errorf("%w: the change cannot be shown to the person who confirms it: a record has no values", shared.ErrValidation)
		}
	}
	if len(ids) != c.View.Count {
		return fmt.Errorf("%w: the change cannot be shown to the person who confirms it: the records do not add up", shared.ErrValidation)
	}
	return nil
}

func (v ChangeView) check() error {
	bad := func(what string) error {
		return fmt.Errorf("%w: the change cannot be shown to the person who confirms it: %s", shared.ErrValidation, what)
	}
	pairs, most := v.Act == changeActPairs, exampleLimit(v.Kind)
	if pairs {
		most = maxDuplicatePairs
	}
	switch {
	case !slices.Contains(changeActs, v.Act):
		return bad("unknown act")
	case !slices.Contains(changeKinds, v.Kind) || v.Count < 1:
		return bad("no records")
	case v.Count > maxChangeRecords:
		return bad(fmt.Sprintf("more than %d records", maxChangeRecords))
	case len(v.IDs) > 0 && len(v.IDs) != v.Count:
		return bad("the records do not add up")
	case len(v.Examples) > most || len(v.Examples) > v.Count:
		return bad("too many examples")
	case v.Asks < 0 || v.Asks > v.Count:
		return bad("the requests do not add up")
	case v.Instead != "" && !slices.Contains(changeActs, v.Instead):
		return bad("unknown act")
	case v.Undo != undoYes && v.Undo != undoNo && (v.Undo != undoDays || v.UndoDays < 1):
		return bad("nothing says whether it can be undone")
	}
	if len(v.BySeverity) > 0 {
		n := 0
		for s, c := range v.BySeverity {
			if !slices.Contains(changeSeverities, s) || c < 0 {
				return bad("unknown severity")
			}
			n += c
		}
		if n != v.Count {
			return bad("the severities do not add up")
		}
	}
	if err := v.checkWords(bad); err != nil {
		return err
	}
	// Everything must be readable by the person: all records as examples, or
	// the rest of them by their ids, which "See all" lists.
	if v.Count > len(v.Examples) && len(v.IDs) == 0 {
		return bad("not every record can be opened")
	}
	// Values that differ from record to record are all on the card.
	if v.Count > len(v.Examples) && !v.ByRecord && slices.ContainsFunc(v.Examples, func(e ChangeRecord) bool { return len(e.Fields) > 0 }) {
		return bad("the records get different values, and not all of them are shown")
	}
	// A pair is only judged with both of its records in sight.
	if pairs && v.Count > len(v.Examples) {
		return bad("not every pair is shown")
	}
	if pairs && v.Text != "" {
		return bad("a list of pairs has no text of an application")
	}
	for _, e := range v.Examples {
		if (e.Into != nil) != pairs || (pairs && (e.Into.ID == "" || e.Into.ID == e.ID || e.Into.Name == "" || e.Into.Into != nil || len(e.Into.Fields) > 0)) {
			return bad("a pair is not whole")
		}
	}
	return nil
}

// checkWords: the card has words for every consequence, count and value.
func (v ChangeView) checkWords(bad func(string) error) error {
	for _, f := range v.Follows {
		if !slices.Contains(changeFollows, f) {
			return bad("unknown consequence")
		}
	}
	for _, c := range slices.Concat(v.LeftOut, v.Lost) {
		if !slices.Contains(changeCounts, c.What) || c.Count < 1 {
			return bad("unknown count")
		}
	}
	fields := slices.Clone(v.Fields)
	for _, e := range v.Examples {
		fields = append(fields, e.Fields...)
	}
	for _, f := range fields {
		if !slices.Contains(changeFieldNames, f.Name) || !slices.Contains(changeFieldTypes, f.Type) {
			return bad("unknown value " + f.Name)
		}
	}
	return nil
}

// cleaned has every name on one line without hidden characters, and grouped
// old values cut to a few, the most frequent first.
func (v ChangeView) cleaned() ChangeView {
	line := func(s string) string { return safetext.SingleLine(s, maxChangeName) }
	lines := func(in []string) []string {
		out := slices.Clone(in)
		for i := range out {
			out[i] = line(out[i])
		}
		return out
	}
	fields := func(in []ChangeField) []ChangeField {
		out := slices.Clone(in)
		for i := range out {
			out[i].New.Label = line(out[i].New.Label)
			out[i].Old = slices.Clone(out[i].Old)
			slices.SortStableFunc(out[i].Old, func(a, b ChangeValue) int { return b.Count - a.Count })
			if len(out[i].Old) > maxChangeOld {
				for _, o := range out[i].Old[maxChangeOld:] {
					out[i].OldMore += max(o.Count, 1)
				}
				out[i].Old = out[i].Old[:maxChangeOld]
			}
			out[i].New.Values = lines(out[i].New.Values)
			for j := range out[i].Old {
				out[i].Old[j].Label = line(out[i].Old[j].Label)
				out[i].Old[j].Values = lines(out[i].Old[j].Values)
			}
		}
		return out
	}
	v.Fields = fields(v.Fields)
	v.Examples = slices.Clone(v.Examples)
	for i := range v.Examples {
		v.Examples[i].Name = line(v.Examples[i].Name)
		v.Examples[i].Place = line(v.Examples[i].Place)
		if into := v.Examples[i].Into; into != nil {
			kept := *into
			kept.Name, kept.Place = line(kept.Name), line(kept.Place)
			v.Examples[i].Into = &kept
		}
		v.Examples[i].Fields = fields(v.Examples[i].Fields)
	}
	v.SendsTo = slices.Clone(v.SendsTo)
	for i := range v.SendsTo {
		v.SendsTo[i].Name = line(v.SendsTo[i].Name)
	}
	v.Text = safetext.Clean(v.Text)
	return v
}

// handOver is the answer of a tool whose act only the person does: the page
// with the case, and what to do there. path is a page of the console; it
// grants nothing to whoever holds the link.
func (h *MCPHandler) handOver(tenantID, path, todo string) map[string]any {
	page := h.consoleURL(path, tenantID)
	return answered(map[string]any{
		argStatus: "person_needed",
		fieldURL:  page,
		fieldLink: page,
		"todo":    todo,
		answerNext: "Only the user can do this. Give them the link and say what is there to decide. " +
			"Do not say that it is done; read it again later.",
	}, answerWaiting, sayNotDoneYet+"Only the user can do this, on the page in link.")
}
