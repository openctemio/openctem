package ticketmap

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Field states. Every tracker field of a destination is in exactly one.
// Validate reports required_unmapped and required_minimized from these
// states, and the editor draws its field list from the same states, so the
// list and the check can never disagree.
const (
	// FieldMapped: an outbound row writes the field.
	FieldMapped = "mapped"
	// FieldAuto: nothing in the mapping writes it, but it is set without the
	// admin (project, issue type, the title as summary, a tracker default).
	FieldAuto = "auto"
	// FieldNeedsYou: a required field that would be sent empty.
	FieldNeedsYou = "needs_you"
	// FieldOptional: not required and not written.
	FieldOptional = "optional"
)

// How a FieldAuto field is set.
const (
	AutoProject     = "project"
	AutoIssueType   = "issue_type"
	AutoTitle       = "title"
	AutoJiraDefault = "tracker_default"
)

// Why a field needs the admin.
const (
	ReasonUnmapped  = "unmapped"
	ReasonMinimized = "minimized"
)

// Tracker field ids and attributes the coverage rules name.
const (
	summaryField     = "summary"
	summaryName      = "Summary"
	descriptionField = "description"
	taskTitleAttr    = "task.title"
	findingTitleAttr = "finding.title"
)

// FieldState is the coverage of one tracker field by a spec.
type FieldState struct {
	FieldID  string `json:"field_id"`
	Name     string `json:"name"`
	Required bool   `json:"required"`
	State    string `json:"state"`
	// RowID and Source name the outbound row that writes the field (Source
	// is an attribute path, "template" or "const").
	RowID     string `json:"row_id,omitempty"`
	Source    string `json:"source,omitempty"`
	Suggested bool   `json:"suggested,omitempty"`
	// Auto says how a FieldAuto field is set; Default names the tracker
	// default (AutoJiraDefault) when it has a name.
	Auto    string `json:"auto,omitempty"`
	Default string `json:"default,omitempty"`
	// Reason says why a field needs the admin; Attr is the attribute the
	// data level blocks (ReasonMinimized).
	Reason string `json:"reason,omitempty"`
	Attr   string `json:"attr,omitempty"`
	// Suggestion would cover the field: for one that needs the admin when
	// its name and type make the meaning clear, for an optional one only when
	// strong. It never uses an attribute the data level blocks.
	Suggestion *Suggestion `json:"suggestion,omitempty"`
}

// CleanName is a tracker name as shown and compared: NFC-normalised, with
// surrounding white space removed ("Location Finding " is "Location Finding").
func CleanName(s string) string {
	return strings.TrimSpace(norm.NFC.String(s))
}

// TitleAttr is the attribute a summary defaults to for an object kind.
func TitleAttr(kind ObjectKind) string {
	if kind == ObjectTask {
		return taskTitleAttr
	}
	return findingTitleAttr
}

// FieldStates returns the state of every field of meta under spec s, in the
// order of meta.Fields. It is the one rule for "is this field covered".
func FieldStates(kind ObjectKind, s Spec, meta ProjectMeta) []FieldState {
	writer := map[string]Row{}
	for _, r := range s.Fields {
		if !r.Direction.outbound() {
			continue
		}
		if _, dup := writer[r.Target.FieldID]; !dup {
			writer[r.Target.FieldID] = r
		}
	}
	level := s.Minimization
	if level.rank() == 0 {
		level = MinSummary
	}
	out := make([]FieldState, 0, len(meta.Fields))
	for _, f := range meta.Fields {
		st := FieldState{FieldID: f.ID, Name: CleanName(f.Name), Required: f.Required}
		r, written := writer[f.ID]
		switch {
		case f.ID == "project":
			st.State, st.Auto = FieldAuto, AutoProject
		case f.ID == "issuetype":
			st.State, st.Auto = FieldAuto, AutoIssueType
		case written:
			st.State, st.RowID, st.Suggested = FieldMapped, r.ID, r.Suggested
			st.Source = string(r.Source.Kind)
			if r.Source.Kind == SourceAttr {
				st.Source = r.Source.Attr
				// A required field whose only source the data level blocks
				// is sent empty: the tracker refuses the issue.
				if a, ok := LookupAttr(kind, r.Source.Attr); ok && f.Required && !level.Allows(a.Tier) {
					st.State, st.Reason, st.Attr = FieldNeedsYou, ReasonMinimized, a.Path
				}
			}
		case f.ID == summaryField:
			// No summary row: the object's title is sent (RenderOutbound).
			st.State, st.Auto = FieldAuto, AutoTitle
		case f.Required && f.HasDefault:
			st.State, st.Auto, st.Default = FieldAuto, AutoJiraDefault, f.Default
		case f.Required:
			st.State, st.Reason = FieldNeedsYou, ReasonUnmapped
		default:
			st.State = FieldOptional
		}
		// Every field that is not covered well gets a suggestion: always when
		// it needs the admin, and for optional fields or a Jira default only
		// when the suggestion is strong ("worth adding").
		offer := st.State == FieldNeedsYou ||
			(!written && (st.State == FieldOptional || st.Auto == AutoJiraDefault))
		if offer && f.ID != "parent" {
			if sug, ok := Suggest(kind, f, level); ok && (st.State == FieldNeedsYou || sug.Strong) {
				sug.Row.ID, sug.Row.Suggested = "suggest-"+f.ID, true
				if st.RowID != "" {
					sug.Row.ID = st.RowID // replaces the blocked row
				}
				st.Suggestion = &sug
			}
		}
		out = append(out, st)
	}
	return out
}
