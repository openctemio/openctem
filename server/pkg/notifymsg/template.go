package notifymsg

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Var is a template variable. The set is closed: a template naming anything
// else is refused on save, and a stored one that no longer validates is not
// used (the default layout is), so a message never shows raw braces.
type Var string

// The template variables. The severity marker (emoji, color) and the link
// are rendered by the channel, never by a template.
const (
	VarTitle        Var = "title"
	VarSeverity     Var = "severity"
	VarAsset        Var = "asset"
	VarAssetType    Var = "asset_type"
	VarWhat         Var = "what"
	VarWhy          Var = "why"
	VarNextStep     Var = "next_step"
	VarOrganization Var = "organization"
	VarCount        Var = "count"
	VarDescription  Var = "description"
)

// Vars lists the template variables in display order.
func Vars() []Var {
	return []Var{VarTitle, VarSeverity, VarAsset, VarAssetType, VarWhat, VarWhy, VarNextStep,
		VarOrganization, VarCount, VarDescription}
}

func knownVar(name string) bool {
	for _, v := range Vars() {
		if string(v) == name {
			return true
		}
	}
	return false
}

// Template limits.
const (
	MaxTemplateRunes = 2000
	MaxTemplateLines = 20
	maxVarNameRunes  = 40
)

// Template errors. Every validation error wraps ErrInvalidTemplate.
var (
	ErrInvalidTemplate = errors.New("invalid message template")
)

// Variables of the free-form templates stored before the set was closed
// (the console presets used {severity_emoji}, {body}, {url}, {timestamp}).
// Saving refuses them like any other unknown name, but a stored template
// that uses them still renders, read-time only (nothing is rewritten in the
// database): {body} was the event's text, which is {description} now; the
// channel adds the severity marker and the link itself, and the message
// carries its own time, so the other three render empty and a line made only
// of them is dropped ("View details: {url}" disappears).
var oldVars = map[string]Var{
	"body":           VarDescription,
	"severity_emoji": varNone,
	"url":            varNone,
	"timestamp":      varNone,
}

// varNone is a variable that never has a value.
const varNone Var = "-"

// oldVariables reports which of names are variables of the earlier
// free-form templates, sorted.
func oldVariables(names []string) []string {
	var out []string
	for _, n := range names {
		if _, ok := oldVars[n]; ok {
			out = append(out, n)
		}
	}
	return out
}

// UnknownVariablesError names the variables a template uses that are not in
// the closed set.
type UnknownVariablesError struct{ Names []string }

func (e *UnknownVariablesError) Error() string {
	return "unknown template variable: " + strings.Join(e.Names, ", ")
}

// Unwrap makes the error an ErrInvalidTemplate.
func (e *UnknownVariablesError) Unwrap() error { return ErrInvalidTemplate }

// Template is a parsed message template: lines of literal text and
// variables.
type Template struct {
	lines [][]segment
}

type segment struct {
	text string
	v    Var // non-empty: a variable
}

// ParseTemplate parses and validates src. `{name}` is a variable, `{{` and
// `}}` are literal braces; anything else with a brace is an error.
func ParseTemplate(src string) (*Template, error) {
	t, _, err := parseTemplate(src, false)
	return t, err
}

// parseStored parses a stored template: like ParseTemplate, but the
// variables of the earlier free-form templates (oldVars) are read as their
// current meaning. used lists the old names found, sorted.
func parseStored(src string) (t *Template, used []string, err error) {
	return parseTemplate(src, true)
}

func parseTemplate(src string, allowOld bool) (*Template, []string, error) {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	if !utf8.ValidString(src) {
		return nil, nil, fmt.Errorf("%w: not valid UTF-8", ErrInvalidTemplate)
	}
	if n := utf8.RuneCountInString(src); n > MaxTemplateRunes {
		return nil, nil, fmt.Errorf("%w: %d characters, at most %d", ErrInvalidTemplate, n, MaxTemplateRunes)
	}
	rawLines := strings.Split(src, "\n")
	if len(rawLines) > MaxTemplateLines {
		return nil, nil, fmt.Errorf("%w: %d lines, at most %d", ErrInvalidTemplate, len(rawLines), MaxTemplateLines)
	}
	unknown := map[string]bool{}
	var old map[string]bool
	if allowOld {
		old = map[string]bool{}
	}
	t := &Template{}
	for _, raw := range rawLines {
		line, err := parseLine(raw, unknown, old)
		if err != nil {
			return nil, nil, err
		}
		t.lines = append(t.lines, line)
	}
	if len(unknown) > 0 {
		// The template is unusable anyway: name every variable outside the
		// closed set, the old ones too, so the fix is complete.
		for n := range old {
			unknown[n] = true
		}
		return nil, nil, &UnknownVariablesError{Names: sortedKeys(unknown)}
	}
	return t, sortedKeys(old), nil
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// parseLine parses one line. A name outside the closed set is recorded in
// unknown, unless old is non-nil and the name is a variable of the earlier
// templates: then it is recorded in old and read as its current meaning.
func parseLine(raw string, unknown, old map[string]bool) ([]segment, error) {
	var segs []segment
	var lit strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '{' && i+1 < len(raw) && raw[i+1] == '{':
			lit.WriteByte('{')
			i++
		case c == '}' && i+1 < len(raw) && raw[i+1] == '}':
			lit.WriteByte('}')
			i++
		case c == '}':
			return nil, fmt.Errorf("%w: unmatched }", ErrInvalidTemplate)
		case c == '{':
			end := strings.IndexByte(raw[i+1:], '}')
			if end < 0 {
				return nil, fmt.Errorf("%w: unclosed {", ErrInvalidTemplate)
			}
			name := raw[i+1 : i+1+end]
			if !validVarName(name) {
				return nil, fmt.Errorf("%w: %q is not a variable name (write {{ for a brace)", ErrInvalidTemplate, "{"+safeName(name)+"}")
			}
			v := Var(name)
			if !knownVar(name) {
				if mapped, isOld := oldVars[name]; isOld && old != nil {
					old[name] = true
					v = mapped
				} else {
					unknown[name] = true
				}
			}
			if lit.Len() > 0 {
				segs = append(segs, segment{text: lit.String()})
				lit.Reset()
			}
			segs = append(segs, segment{v: v})
			i += end + 1
		default:
			lit.WriteByte(c)
		}
	}
	if lit.Len() > 0 {
		segs = append(segs, segment{text: lit.String()})
	}
	return segs, nil
}

func validVarName(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > maxVarNameRunes {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func safeName(s string) string {
	if utf8.RuneCountInString(s) > maxVarNameRunes {
		r := []rune(s)
		return string(r[:maxVarNameRunes]) + "..."
	}
	return s
}

// ValidateTemplate reports why src cannot be saved (nil: it can). An empty
// template is valid: it means the default layout.
func ValidateTemplate(src string) error {
	if strings.TrimSpace(src) == "" {
		return nil
	}
	_, err := ParseTemplate(src)
	return err
}

// Render fills the variables from vars and returns the lines. A line whose
// variables all rendered empty is dropped (a "Asset: {asset}" line on a
// minimal channel disappears), runs of blank lines collapse to one, and
// blank lines at either end are removed.
func (t *Template) Render(vars map[Var]string) []string {
	out := make([]string, 0, len(t.lines))
	for _, segs := range t.lines {
		var b strings.Builder
		hasVar, anyValue, leadingEmpty := false, false, false
		for i, s := range segs {
			if s.v == "" {
				b.WriteString(s.text)
				continue
			}
			hasVar = true
			if v := vars[s.v]; v != "" {
				anyValue = true
				b.WriteString(v)
			} else if i == 0 {
				leadingEmpty = true
			}
		}
		if hasVar && !anyValue {
			continue
		}
		line := strings.TrimRight(b.String(), " \t")
		if leadingEmpty {
			// "{severity_emoji} [{severity}] {title}" starts with the space
			// after an empty variable: drop it.
			line = strings.TrimLeft(line, " \t")
		}
		if line == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, line)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// VarsOf is the value of every variable for card c. Values above the
// channel's level are already absent from the card, so a template cannot
// reach them.
func VarsOf(c Card, count int) map[Var]string {
	if count < 1 {
		count = 1
	}
	return map[Var]string{
		VarTitle:        c.Headline,
		VarSeverity:     c.SeverityText(),
		VarAsset:        c.Subject.Name,
		VarAssetType:    strings.ReplaceAll(c.Subject.Type, "_", " "),
		VarWhat:         c.What,
		VarWhy:          c.Why,
		VarNextStep:     c.NextStep,
		VarOrganization: c.Organization,
		VarCount:        fmt.Sprintf("%d", count),
		VarDescription:  c.Description,
	}
}

// ApplyTemplate lays c out with src. An empty template keeps the default
// layout. A stored template that does not validate also keeps it, and the
// validation error says why (ValidationMessage gives the sentence to log or
// show). A stored template that uses variables of the earlier free-form
// templates renders with their current meaning (oldVars), with no error.
func ApplyTemplate(c Card, src string) (Card, error) {
	return ApplyTemplateCount(c, src, 1)
}

// ApplyTemplateCount is ApplyTemplate for a message about count objects (a
// grouped message): the count variable says how many.
func ApplyTemplateCount(c Card, src string, count int) (Card, error) {
	if strings.TrimSpace(src) == "" {
		return c, nil
	}
	t, _, err := parseStored(src)
	if err != nil {
		return c, err
	}
	lines := t.Render(VarsOf(c, count))
	if len(lines) == 0 {
		return c, nil
	}
	c.Custom = lines
	return c, nil
}

// Template issue codes: what is wrong with a stored template, for the
// console to say in the reader's language.
const (
	// IssueOldVariables: the template uses variables of the earlier
	// templates; messages still use it (read as their current meaning), but
	// it cannot be saved unchanged.
	IssueOldVariables = "old_variables"
	// IssueUnknownVariables: the template names variables outside the
	// closed set; messages use the default layout.
	IssueUnknownVariables = "unknown_variables"
	// IssueInvalid: the template is too long, has too many lines or has a
	// misplaced brace; messages use the default layout.
	IssueInvalid = "invalid"
)

// TemplateIssue is what is wrong with a stored template. Variables holds
// variable names only (lower-case letters, digits and underscores, checked
// by the parser), never other template text.
type TemplateIssue struct {
	Code      string
	Variables []string
	// DefaultLayout: messages use the default layout, not the template.
	DefaultLayout bool
}

// CheckStoredTemplate reports what is wrong with a stored template, or nil
// when it is fine (an empty template is fine: it means the default layout).
// It is derived from the text alone, so the console can show it on every
// read with no stored state.
func CheckStoredTemplate(src string) *TemplateIssue {
	if strings.TrimSpace(src) == "" {
		return nil
	}
	_, old, err := parseStored(src)
	if err == nil {
		if len(old) == 0 {
			return nil
		}
		return &TemplateIssue{Code: IssueOldVariables, Variables: old}
	}
	var unk *UnknownVariablesError
	if errors.As(err, &unk) {
		return &TemplateIssue{Code: IssueUnknownVariables, Variables: unk.Names, DefaultLayout: true}
	}
	return &TemplateIssue{Code: IssueInvalid, DefaultLayout: true}
}

// ValidationMessage is the sentence to show a person for an error from
// ValidateTemplate or ParseLevel: fixed text, plus the variable names they
// typed. It never carries a lower error's text.
func ValidationMessage(err error) string {
	var unk *UnknownVariablesError
	switch {
	case errors.As(err, &unk):
		msg := "The message template uses unknown variables: " + strings.Join(unk.Names, ", ") + "."
		if old := oldVariables(unk.Names); len(old) > 0 {
			msg += " Earlier templates used " + strings.Join(old, ", ") +
				": write {description} for the event's text; the channel adds the link, the severity marker and the time itself."
		}
		return msg
	case errors.Is(err, ErrInvalidTemplate):
		return "The message template is not valid: it is too long, has too many lines or has a misplaced brace."
	default:
		return "The detail level must be minimal, standard or full."
	}
}
