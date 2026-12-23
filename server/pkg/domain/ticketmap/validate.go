package ticketmap

import (
	"fmt"
	"sort"
	"strings"
)

// Severity of a validation issue. Errors block publishing; warnings and
// notes are shown in the mapper.
const (
	IssueError   = "error"
	IssueWarning = "warning"
	IssueInfo    = "info"
)

// Issue is one validation finding, attributed to a row or a status entry.
type Issue struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	RowID    string `json:"row_id,omitempty"`
	FieldID  string `json:"field_id,omitempty"`
	State    string `json:"state,omitempty"` // status map entry
	Message  string `json:"message"`
	// Params are the values the message names (a field, an attribute, a
	// count), so a client can word the sentence from Code in its own language.
	// The English Message stays the fallback.
	Params map[string]any `json:"params,omitempty"`
	// MessageCode names the exact sentence when Code is shared by several
	// (type_mismatch, minimized, status_missing, note). Code values never
	// change; a client words the message from MessageCode, or Code when it is
	// absent.
	MessageCode string `json:"message_code,omitempty"`
}

// legacyCode is the stable Code of a sentence's specific code.
func legacyCode(code string) string {
	switch {
	case strings.HasPrefix(code, "type_mismatch_"), code == "assignee_user_only":
		return "type_mismatch"
	case code == "minimized_render":
		return "minimized"
	case code == "inbound_status_missing":
		return "status_missing"
	case code == "tracker_unreachable":
		return "no_metadata"
	case strings.HasPrefix(code, "note_"):
		return "note"
	}
	return code
}

// stable moves a specific code into MessageCode and restores the shared Code.
func stable(issues []Issue) []Issue {
	for i := range issues {
		if c := legacyCode(issues[i].Code); c != issues[i].Code {
			issues[i].MessageCode, issues[i].Code = issues[i].Code, c
		}
	}
	return issues
}

// P builds an Issue's params.
type P = map[string]any

// TrackerUnreachable is the drift check's warning when the live metadata
// cannot be read.
func TrackerUnreachable() Issue {
	return stable([]Issue{{Severity: IssueWarning, Code: "tracker_unreachable", Message: "the tracker could not be reached"}})[0]
}

// HasErrors reports whether any issue blocks publishing.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == IssueError {
			return true
		}
	}
	return false
}

// Validate checks a spec against the destination's metadata. meta may be nil
// (no tracker reachable): then only tracker-independent rules run and a
// warning says so.
//
//nolint:cyclop,gocognit // one pass of independent rules, each short
func Validate(kind ObjectKind, s Spec, meta *ProjectMeta) []Issue {
	var out []Issue
	add := func(sev, code, row, field, msg string, params P) {
		out = append(out, Issue{Severity: sev, Code: code, RowID: row, FieldID: field, Message: msg, Params: params})
	}
	if err := s.CheckShape(kind); err != nil {
		add(IssueError, "shape", "", "", err.Error(), P{paramDetail: err.Error()})
		return out
	}
	if meta == nil {
		add(IssueWarning, "no_metadata", "", "", "the tracker could not be reached: field types, required fields and the workflow were not checked", nil)
	}

	outTargets := map[string]string{} // field id → row id
	inAttrs := map[string]string{}    // attr path → row id
	for _, r := range s.Fields {
		var attr Attribute
		if r.Source.Kind == SourceAttr {
			a, ok := LookupAttr(kind, r.Source.Attr)
			if !ok {
				add(IssueError, "unknown_attr", r.ID, r.Target.FieldID, fmt.Sprintf("%q is not a %s attribute", r.Source.Attr, kind), P{paramAttr: r.Source.Attr, paramKind: string(kind)})
				continue
			}
			attr = a
			if !s.Minimization.Allows(a.Tier) && r.Direction.outbound() {
				add(IssueWarning, "minimized", r.ID, r.Target.FieldID,
					fmt.Sprintf("%q is above the data level %q and will not be sent", a.Path, s.Minimization), P{paramAttr: a.Path, paramLevel: string(s.Minimization)})
			}
		}
		if r.Source.Kind == SourceTemplate {
			tpl, err := ParseTemplate(kind, r.Source.Template)
			if err != nil {
				add(IssueError, "template", r.ID, r.Target.FieldID, err.Error(), P{paramDetail: err.Error()})
			} else {
				for _, p := range tpl.Paths() {
					if a, _ := LookupAttr(kind, p); !s.Minimization.Allows(a.Tier) {
						add(IssueWarning, "minimized_render", r.ID, r.Target.FieldID,
							fmt.Sprintf("%q is above the data level %q and renders empty", p, s.Minimization), P{paramAttr: p, paramLevel: string(s.Minimization)})
					}
				}
			}
		}

		// Conflicts.
		if r.Direction.outbound() {
			if prev, dup := outTargets[r.Target.FieldID]; dup {
				add(IssueError, "duplicate_target", r.ID, r.Target.FieldID,
					fmt.Sprintf("field %s is already written by row %s", r.Target.FieldID, prev), P{paramField: r.Target.FieldID, paramRow: prev})
			}
			outTargets[r.Target.FieldID] = r.ID
		}
		if r.Direction.inbound() {
			// Inbound safety: fixed per attribute, never widened by config.
			if r.Source.Kind != SourceAttr || attr.Inbound == InboundNever || attr.Inbound == "" {
				add(IssueError, "inbound_forbidden", r.ID, r.Target.FieldID,
					fmt.Sprintf("%q cannot be changed from the tracker", r.Source.Attr), P{paramAttr: r.Source.Attr})
			}
			if prev, dup := inAttrs[r.Source.Attr]; dup {
				add(IssueError, "duplicate_inbound", r.ID, r.Target.FieldID,
					fmt.Sprintf("%q is already updated from row %s", r.Source.Attr, prev), P{paramAttr: r.Source.Attr, paramRow: prev})
			}
			inAttrs[r.Source.Attr] = r.ID
		}
		if r.Direction == DirBoth {
			if r.Transform.Kind == TransformValueMap && !bijective(r.Transform.Map) {
				add(IssueWarning, "not_invertible", r.ID, r.Target.FieldID,
					"the value map is not one-to-one: inbound values that several OpenCTEM values map to are ambiguous", nil)
			}
			if r.Winner == WinnerTracker && r.Sync == SyncAlways {
				add(IssueWarning, "winner_sync", r.ID, r.Target.FieldID,
					"the tracker wins this field, so OpenCTEM only writes it on create", nil)
			}
		}

		if meta == nil {
			continue
		}
		f, ok := meta.Field(r.Target.FieldID)
		if !ok {
			add(IssueError, "unknown_field", r.ID, r.Target.FieldID,
				fmt.Sprintf("field %s is not on the %s create screen of %s", fieldLabel(r.Target), meta.IssueType, meta.ProjectKey),
				P{paramField: fieldLabel(r.Target), paramIssueType: meta.IssueType, paramProject: meta.ProjectKey})
			continue
		}
		out = append(out, typeCheck(kind, r, attr, f)...)
		if r.Suggested {
			src := r.Source.Attr
			if src == "" {
				src = string(r.Source.Kind)
			}
			add(IssueInfo, "suggested_row", r.ID, r.Target.FieldID,
				fmt.Sprintf("field %q was filled in automatically from %q: check it, then accept or change it", f.Name, src),
				P{paramName: f.Name, paramAttr: src})
		}
	}

	if meta != nil {
		out = append(out, coverageIssues(kind, s, *meta)...)
	}

	out = dropShadowed(out)
	out = append(out, dedupIssues(outTargets)...)
	out = append(out, validateStatus(kind, s.Status, meta)...)
	sort.SliceStable(out, func(i, j int) bool { return sevRank(out[i].Severity) < sevRank(out[j].Severity) })
	return stable(out)
}

// coverageIssues reports the required fields FieldStates marks as needing
// the admin. A required field blocked by the data level replaces the row's
// "minimized" warning: the tracker would get it empty and refuse the issue.
func coverageIssues(kind ObjectKind, s Spec, meta ProjectMeta) []Issue {
	var out []Issue
	for _, st := range FieldStates(kind, s, meta) {
		if st.State != FieldNeedsYou {
			continue
		}
		if st.Reason == ReasonMinimized {
			out = append(out, Issue{Severity: IssueError, Code: "required_minimized", RowID: st.RowID, FieldID: st.FieldID,
				Message: fmt.Sprintf("required field %q gets no data: %q is above the data level %q", st.Name, st.Attr, s.Minimization),
				Params:  P{paramName: st.Name, paramAttr: st.Attr, paramLevel: string(s.Minimization)}})
			continue
		}
		out = append(out, Issue{Severity: IssueError, Code: "required_unmapped", FieldID: st.FieldID,
			Message: fmt.Sprintf("required field %q has no mapping", st.Name), Params: P{paramName: st.Name}})
	}
	return out
}

// dropShadowed removes a row's "minimized" warning when the same row has a
// required_minimized error.
func dropShadowed(issues []Issue) []Issue {
	blocked := map[string]bool{}
	for _, i := range issues {
		if i.Code == "required_minimized" {
			blocked[i.RowID] = true
		}
	}
	if len(blocked) == 0 {
		return issues
	}
	out := issues[:0]
	for _, i := range issues {
		if i.Code == "minimized" && blocked[i.RowID] {
			continue
		}
		out = append(out, i)
	}
	return out
}

func sevRank(s string) int {
	switch s {
	case IssueError:
		return 0
	case IssueWarning:
		return 1
	}
	return 2
}

func fieldLabel(t Target) string {
	if t.Name != "" {
		return fmt.Sprintf("%q (%s)", t.Name, t.FieldID)
	}
	return t.FieldID
}

func bijective(m map[string]string) bool {
	seen := map[string]bool{}
	for _, v := range m {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

// typeCheck checks one row's source and transform against the field.
//
//nolint:cyclop // a table of shape pairs
func typeCheck(kind ObjectKind, r Row, attr Attribute, f FieldMeta) []Issue {
	var out []Issue
	bad := func(code, msg string, params P) {
		out = append(out, Issue{Severity: IssueError, Code: code, RowID: r.ID, FieldID: f.ID, Message: msg, Params: params})
	}
	shape := shapeOf(f.Schema)
	if shape == shapeOther {
		out = append(out, Issue{Severity: IssueWarning, Code: "unsupported_field", RowID: r.ID, FieldID: f.ID,
			Message: fmt.Sprintf("field %q has type %q, which is sent as text and may be refused", f.Name, f.Schema.Type),
			Params:  P{paramName: f.Name, paramType: f.Schema.Type}})
		return out
	}
	// Values a value map or constant can produce must be allowed.
	checkAllowed := func(vals ...string) {
		if len(f.AllowedValues) == 0 {
			return
		}
		for _, v := range vals {
			if v != "" && !allowedHas(f.AllowedValues, v) {
				bad("value_not_allowed", fmt.Sprintf("%q is not an allowed value of %q", v, f.Name), P{paramValue: v, paramName: f.Name})
			}
		}
	}
	src := attr.Type
	switch r.Source.Kind {
	case SourceTemplate:
		src = TypeText
	case SourceConst:
		src = TypeText
	}
	switch shape {
	case shapeText:
		if src == TypeUser {
			bad("type_mismatch_text", fmt.Sprintf("%q is a text field; a user cannot be written to it", f.Name), P{paramName: f.Name})
		}
	case shapeNumber:
		if src != TypeNumber {
			bad("type_mismatch_number", fmt.Sprintf("%q is a number field; map a number attribute", f.Name), P{paramName: f.Name})
		}
	case shapeDate:
		if src != TypeDate {
			bad("type_mismatch_date", fmt.Sprintf("%q is a date field; map a date attribute", f.Name), P{paramName: f.Name})
		}
	case shapeUser:
		if src != TypeUser {
			bad("type_mismatch_user", fmt.Sprintf("%q is a user field; map a user attribute", f.Name), P{paramName: f.Name})
		}
	case shapeOption:
		switch {
		case r.Source.Kind == SourceConst:
			checkAllowed(r.Source.Value)
		case r.Transform.Kind == TransformValueMap:
			vals := make([]string, 0, len(r.Transform.Map)+1)
			for _, v := range r.Transform.Map {
				vals = append(vals, v)
			}
			checkAllowed(append(vals, r.Transform.Default)...)
			if attr.Path == attrPriorityClass {
				if shared := classesSharingOption(r.Transform.Map); shared != "" {
					out = append(out, Issue{Severity: IssueInfo, Code: "priority_classes_share_option", RowID: r.ID, FieldID: f.ID,
						Message: fmt.Sprintf("%q sends several priority classes as one option: %s", f.Name, shared), Params: P{paramName: f.Name, paramValues: shared}})
				}
			}
			if attr.Type == TypeEnum {
				var toDefault []string
				for _, e := range attr.Enum {
					if _, ok := r.Transform.Map[e]; !ok && r.Transform.Default == "" {
						out = append(out, Issue{Severity: IssueWarning, Code: "value_map_gap", RowID: r.ID, FieldID: f.ID,
							Message: fmt.Sprintf("%q has no value for %q and no default", f.Name, e), Params: P{paramName: f.Name, paramValue: e}})
					} else if !ok {
						toDefault = append(toDefault, e)
					}
				}
				// A map built automatically says which values it could not
				// match by name and sends as the default.
				if r.Suggested && len(toDefault) > 0 {
					out = append(out, Issue{Severity: IssueWarning, Code: "value_map_default", RowID: r.ID, FieldID: f.ID,
						Message: fmt.Sprintf("%q has no option matching %s: they are sent as %q", f.Name, strings.Join(toDefault, ", "), r.Transform.Default),
						Params:  P{paramName: f.Name, paramValues: strings.Join(toDefault, ", "), paramValue: r.Transform.Default}})
				}
			}
		case r.Source.Kind == SourceTemplate:
			bad("type_mismatch_value_map", fmt.Sprintf("%q accepts only its listed values; use a value map", f.Name), P{paramName: f.Name})
		default:
			out = append(out, Issue{Severity: IssueWarning, Code: "unchecked_values", RowID: r.ID, FieldID: f.ID,
				Message: fmt.Sprintf("%q accepts only its listed values; values are sent as they are", f.Name), Params: P{paramName: f.Name}})
		}
	case shapeLabels, shapeOptions:
		if src != TypeList && src != TypeEnum && r.Source.Kind != SourceConst {
			bad("type_mismatch_list", fmt.Sprintf("%q is a list field; map a list attribute", f.Name), P{paramName: f.Name})
		}
		if shape == shapeOptions && r.Transform.Kind == TransformValueMap {
			vals := make([]string, 0, len(r.Transform.Map))
			for _, v := range r.Transform.Map {
				vals = append(vals, v)
			}
			checkAllowed(vals...)
		}
	}
	if r.Direction.inbound() && attr.Inbound == InboundAssign && shape != shapeUser {
		bad("assignee_user_only", "an assignee can only be read back from a user field", nil)
	}
	_ = kind
	return out
}

// validateStatus checks the status map against the workflow: every target
// status exists, is reachable, and every required transition field is filled.
func validateStatus(kind ObjectKind, m StatusMap, meta *ProjectMeta) []Issue {
	var out []Issue
	if meta == nil || len(meta.Workflow.Statuses) == 0 {
		if len(m.Outbound) > 0 {
			out = append(out, Issue{Severity: IssueWarning, Code: "no_workflow", Message: "the workflow could not be read: status targets were not checked"})
		}
		return out
	}
	wf := meta.Workflow
	states := OutboundStates(kind)
	for _, st := range states {
		t, ok := m.Outbound[st]
		if !ok {
			continue
		}
		if _, ok := wf.Status(t.StatusID); !ok {
			out = append(out, Issue{Severity: IssueError, Code: "status_missing", State: st,
				Message: fmt.Sprintf("%s → status %s is not in the workflow (removed or renamed?)", st, statusLabel(t)),
				Params:  P{paramState: st, paramStatus: statusLabel(t)}})
			continue
		}
		if t.Resolution != "" && len(wf.Resolutions) > 0 && !allowedHas(wf.Resolutions, t.Resolution) {
			out = append(out, Issue{Severity: IssueError, Code: "resolution_not_allowed", State: st,
				Message: fmt.Sprintf("%s: resolution %q does not exist", st, t.Resolution),
				Params:  P{paramState: st, paramResolution: t.Resolution}})
		}
		reachable, firstErr := 0, error(nil)
		for _, from := range wf.Statuses {
			if from.ID == t.StatusID {
				reachable++
				continue
			}
			if _, err := wf.Plan(from.ID, t); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("from %q: %w", from.Name, err)
				}
				continue
			}
			reachable++
		}
		target, _ := wf.Status(t.StatusID)
		switch {
		case reachable <= 1 && len(wf.Statuses) > 1 && target.Category == CategoryNew:
			// A to-do status only new issues are in: nothing moves back there.
			out = append(out, Issue{Severity: IssueWarning, Code: "status_initial_only", State: st,
				Message: fmt.Sprintf("%s → %s: only new issues are in this status; an issue that moved on is left where it is", st, statusLabel(t)),
				Params:  P{paramState: st, paramStatus: statusLabel(t)}})
		case reachable <= 1 && len(wf.Statuses) > 1:
			out = append(out, Issue{Severity: IssueError, Code: "status_unreachable", State: st,
				Message: fmt.Sprintf("%s → %s cannot be reached: %v", st, statusLabel(t), firstErr),
				Params:  P{paramState: st, paramStatus: statusLabel(t), paramReason: fmt.Sprint(firstErr)}})
		case firstErr != nil:
			out = append(out, Issue{Severity: IssueWarning, Code: "status_partly_reachable", State: st,
				Message: fmt.Sprintf("%s → %s is not reachable from every status (%v); the issue stays put and the error is reported", st, statusLabel(t), firstErr),
				Params:  P{paramState: st, paramStatus: statusLabel(t), paramReason: fmt.Sprint(firstErr)}})
		}
	}
	for i, r := range m.Inbound {
		if r.StatusID != "" {
			if _, ok := wf.Status(r.StatusID); !ok {
				out = append(out, Issue{Severity: IssueError, Code: "inbound_status_missing", State: r.StatusID,
					Message: fmt.Sprintf("inbound rule %d names a status that is not in the workflow", i+1),
					Params:  P{paramIndex: i + 1}})
			}
		}
	}
	for _, s := range wf.Statuses {
		intent, mapped := m.IntentFor(StatusEvent{StatusID: s.ID, Category: s.Category})
		switch {
		case !mapped && s.Category == CategoryDone:
			out = append(out, Issue{Severity: IssueWarning, Code: "done_status_unmapped", State: s.ID,
				Message: fmt.Sprintf("done status %q has no rule: moving an issue there changes nothing and leaves a note; choose what it means", s.Name),
				Params:  P{paramStatus: s.Name}})
		case !mapped:
			out = append(out, Issue{Severity: IssueInfo, Code: "status_unmapped", State: s.ID,
				Message: fmt.Sprintf("status %q has no inbound rule: moving an issue there does nothing", s.Name),
				Params:  P{paramStatus: s.Name}})
		case s.Category == CategoryDone && intent == IntentFixClaim && !ownRule(m, s.ID) && !clearlyFixed(s.Name):
			// Only a rule for every done status says "fixed" here: False
			// Positive, Risk Accepted or "Closed" would claim a fix.
			out = append(out, Issue{Severity: IssueWarning, Code: "done_counts_as_fix", State: s.ID,
				Message: fmt.Sprintf("done status %q counts as a fix through the rule for every done status; map it on its own", s.Name),
				Params:  P{paramStatus: s.Name}})
		}
	}
	out = append(out, resolutionIssues(kind, m, wf)...)
	return out
}

// ownRule reports whether a rule names the status itself (any resolution).
func ownRule(m StatusMap, statusID string) bool {
	for _, r := range m.Inbound {
		if r.StatusID == statusID && r.Resolution == "" {
			return true
		}
	}
	return false
}

func clearlyFixed(name string) bool {
	i, ok := DoneMeaning(name)
	return ok && i == IntentFixClaim
}

// resolutionIssues reports a close that would leave the resolution empty:
// the transition into a mapped done status offers the resolution field but
// the target sets none, or no transition into a done status offers it at
// all (closed issues then stay unresolved in the tracker).
func resolutionIssues(kind ObjectKind, m StatusMap, wf Workflow) []Issue {
	if len(wf.Resolutions) == 0 {
		return nil
	}
	// offers reports whether a transition into the status offers the
	// resolution field, and whether it is optional there (a required one
	// left empty already fails as unreachable).
	offers := func(statusID string) (offered, optional bool) {
		for _, t := range wf.Transitions {
			if t.To != statusID {
				continue
			}
			for _, f := range t.Fields {
				if f.ID == ResolutionFieldID {
					offered = true
					optional = optional || !f.Required
				}
			}
		}
		return offered, optional
	}
	var out []Issue
	anyDone, anyOffers := false, false
	for _, st := range OutboundStates(kind) {
		t, ok := m.Outbound[st]
		if !ok {
			continue
		}
		target, ok := wf.Status(t.StatusID)
		if !ok || target.Category != CategoryDone {
			continue
		}
		anyDone = true
		offered, optional := offers(t.StatusID)
		if !offered {
			continue
		}
		anyOffers = true
		if t.Resolution == "" && optional {
			out = append(out, Issue{Severity: IssueWarning, Code: "resolution_unset", State: st,
				Message: fmt.Sprintf("%s → %s: the transition offers a resolution but none is set; the issue closes unresolved", st, statusLabel(t)),
				Params:  P{paramState: st, paramStatus: statusLabel(t)}})
		}
	}
	if anyDone && !anyOffers && len(wf.Transitions) > 0 {
		out = append(out, Issue{Severity: IssueWarning, Code: "resolution_never_set",
			Message: "no transition into a done status sets a resolution: closed issues stay unresolved in the tracker"})
	}
	return out
}

func statusLabel(t StatusTarget) string {
	if t.Name != "" {
		return fmt.Sprintf("%q", t.Name)
	}
	return t.StatusID
}

// Drift compares a version's snapshot with the live metadata and reports what
// changed under the mapping: fields removed or renamed, new required fields,
// allowed values removed, workflow statuses removed.
func Drift(snapshot, live ProjectMeta, s Spec) []Issue {
	var out []Issue
	used := map[string]bool{}
	for _, r := range s.Fields {
		used[r.Target.FieldID] = true
	}
	for _, old := range snapshot.Fields {
		nf, ok := live.Field(old.ID)
		switch {
		case !ok && used[old.ID]:
			out = append(out, Issue{Severity: IssueError, Code: "field_removed", FieldID: old.ID,
				Message: fmt.Sprintf("field %q was removed from the create screen", old.Name), Params: P{paramName: old.Name}})
		case ok && nf.Name != old.Name && used[old.ID]:
			out = append(out, Issue{Severity: IssueInfo, Code: "field_renamed", FieldID: old.ID,
				Message: fmt.Sprintf("field %q is now called %q (still mapped by id)", old.Name, nf.Name),
				Params:  P{paramName: old.Name, paramNewName: nf.Name}})
		}
		if ok && used[old.ID] {
			for _, v := range old.AllowedValues {
				if !allowedHas(nf.AllowedValues, v.Name) && len(nf.AllowedValues) > 0 {
					out = append(out, Issue{Severity: IssueWarning, Code: "value_removed", FieldID: old.ID,
						Message: fmt.Sprintf("value %q of %q no longer exists", v.Name, nf.Name),
						Params:  P{paramValue: v.Name, paramName: nf.Name}})
				}
			}
		}
	}
	for _, f := range live.Fields {
		if _, existed := snapshot.Field(f.ID); !existed && f.Required && !f.HasDefault && !used[f.ID] {
			out = append(out, Issue{Severity: IssueError, Code: "new_required_field", FieldID: f.ID,
				Message: fmt.Sprintf("new required field %q has no mapping", f.Name), Params: P{paramName: f.Name}})
		}
	}
	for _, st := range snapshot.Workflow.Statuses {
		if _, ok := live.Workflow.Status(st.ID); !ok {
			out = append(out, Issue{Severity: IssueError, Code: "status_removed", State: st.ID,
				Message: fmt.Sprintf("workflow status %q was removed", st.Name), Params: P{paramName: st.Name}})
		}
	}
	return stable(out)
}

// Fields the create-dedup check looks at.
const (
	dedupLabelsField = "labels"
	dedupTextField   = "description"
)

// dedupIssues says how a retried create finds the issue it already made.
// The marker label is the sure way, and it goes only where the mapping
// sends labels (a create screen without labels refuses one). Without
// labels the description carries a reference line that a text search
// finds; with neither, a create whose answer was lost can open a second
// issue.
func dedupIssues(outTargets map[string]string) []Issue {
	if _, ok := outTargets[dedupLabelsField]; ok {
		return nil
	}
	if _, ok := outTargets[dedupTextField]; ok {
		return []Issue{{Severity: IssueWarning, Code: "dedup_by_text", FieldID: dedupLabelsField,
			Message: "no labels are sent: a retried create finds its issue only by a reference line in the description, a weaker match; add a Labels row (and Labels to the create screen)"}}
	}
	return []Issue{{Severity: IssueWarning, Code: "dedup_none", FieldID: dedupLabelsField,
		Message: "neither labels nor a description are sent: a create whose answer was lost can open a second issue"}}
}

// classesSharingOption names the priority classes that are sent as one option
// ("P1 and P2: High"), "" when every class has its own.
func classesSharingOption(m map[string]string) string {
	by := map[string][]string{}
	for _, c := range []string{"P0", "P1", "P2", "P3"} {
		if v := m[c]; v != "" {
			by[v] = append(by[v], c)
		}
	}
	var parts []string
	for _, c := range []string{"P0", "P1", "P2", "P3"} {
		if v := m[c]; v != "" && len(by[v]) > 1 && by[v][0] == c {
			parts = append(parts, strings.Join(by[v], " and ")+": "+v)
		}
	}
	return strings.Join(parts, "; ")
}
