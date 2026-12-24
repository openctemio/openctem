package automation

import (
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The texts of a notification step (title, body, severity, link) may name
// values of the run and of its event: {{.run_id}}, {{.trigger.risk_score}},
// {{.trigger.finding.title}}. The author's text is read once: a value is
// written as it is and never read as a placeholder. Only the names listed
// here exist; any other, or one this event does not have, stays as the
// author wrote it, so a reader sees what is wrong.

// placeholderRE matches {{.name}} and {{ .name }}.
var placeholderRE = regexp.MustCompile(`\{\{\s*\.([a-z_]+(?:\.[a-z_]+){0,2})\s*\}\}`)

// Names a message may use besides those of the event.
const (
	nameTenant   = "tenant_id"
	nameRun      = "run_id"
	nameWorkflow = "workflow_id"
	nameNode     = "node_key"
	// keyAssets is the list of assets of an event; a message gets their names.
	keyAssets = "assets"
	// keySeverity and keyLink are texts of the step: its severity and its link.
	keySeverity = "severity"
	keyLink     = "url"
)

// triggerValues are the single values of an event a message may name: of any
// event, of an AI triage and of discovered assets.
var triggerValues = strings.Fields(`
	event_type
	triage_id finding_id severity_assessment severity_justification risk_score
	exploitability exploitability_details business_impact priority_rank
	false_positive_likelihood false_positive_reason summary needs_review
	validation_warnings error_message
	asset_count internet_facing internet_facing_count truncated`)

// triggerObjects are the objects of an event a message may name, with their
// fields in the order they are written.
var triggerObjects = objectFields(`
	finding: id title severity status source tool_name asset_id
	asset: id name type exposure internet_facing criticality discovery_source discovery_tool
	scan: run_id scan_workflow_id scan_id status trigger_type total_findings completed_at
	changes: old_status new_status`)

// objectFields reads lines of "object: field field".
func objectFields(lines string) map[string][]string {
	out := map[string][]string{}
	for line := range strings.Lines(lines) {
		if object, fields, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			out[object] = strings.Fields(fields)
		}
	}
	return out
}

const (
	// maxPlaceholderRunes caps one value of the event in a message.
	maxPlaceholderRunes = 2000
	// maxNoticeRunes caps a text of the step without a cap of its own.
	maxNoticeRunes = 20000
)

// noticeRunes are the caps of the step's short texts.
var noticeRunes = map[string]int{"title": 300, keySeverity: 50, keyLink: 2000}

// resolveString is the text config holds under key with its placeholders
// filled in. Secrets are masked in each value before it is cut, and again in
// the whole text (one can be split across values). In the link the author's
// text stays as it is and a value is escaped, so it cannot change where the
// link goes.
func (h *DefaultNotificationHandler) resolveString(config map[string]any, key string, input *NotificationInput) string {
	text, ok := config[key].(string)
	if !ok {
		return ""
	}
	limit, ok := noticeRunes[key]
	if !ok {
		limit = maxNoticeRunes
	}
	link := key == keyLink
	// Twice the cap: masking can shorten the text.
	out := fillPlaceholders(text, 2*limit, func(name string) (string, bool) {
		v, ok := placeholderValue(name, input)
		if !ok {
			return "", false
		}
		v = safetext.Truncate(safetext.RedactSecrets(safetext.Clean(v)), maxPlaceholderRunes)
		if link {
			v = strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
		}
		return v, true
	})
	if !link {
		out = safetext.RedactSecrets(out)
	}
	return safetext.Truncate(out, limit)
}

// fillPlaceholders writes text with each placeholder replaced by its value,
// in one pass, and stops once maxRunes characters are written.
func fillPlaceholders(text string, maxRunes int, value func(name string) (string, bool)) string {
	var b strings.Builder
	n, last := 0, 0
	write := func(s string) {
		b.WriteString(s)
		n += utf8.RuneCountInString(s)
	}
	for _, m := range placeholderRE.FindAllStringSubmatchIndex(text, -1) {
		if n > maxRunes {
			return b.String()
		}
		write(text[last:m[0]])
		last = m[1]
		if v, ok := value(text[m[2]:m[3]]); ok {
			write(v)
		} else {
			write(text[m[0]:m[1]])
		}
	}
	write(text[last:])
	return b.String()
}

// placeholderValue is the value of a placeholder; false when there is no
// such placeholder or the event does not have it.
func placeholderValue(name string, in *NotificationInput) (string, bool) {
	switch name {
	case nameTenant:
		return in.TenantID.String(), true
	case nameRun:
		return in.RunID.String(), true
	case nameWorkflow:
		return in.WorkflowID.String(), true
	case nameNode:
		return sanitizeForLogging(in.NodeKey), true
	}
	path, ok := strings.CutPrefix(name, "trigger.")
	if !ok {
		return "", false
	}
	key, field, nested := strings.Cut(path, ".")
	v, ok := in.TriggerData[key]
	if !ok {
		return "", false
	}
	if fields, isObject := triggerObjects[key]; isObject {
		obj, ok := v.(map[string]any)
		if !ok {
			return "", false
		}
		if !nested {
			return objectText(obj, fields)
		}
		if !slices.Contains(fields, field) {
			return "", false
		}
		return valueText(obj[field])
	}
	switch {
	case nested:
		return "", false
	case key == keyAssets:
		return assetNames(v)
	case slices.Contains(triggerValues, key):
		return valueText(v)
	}
	return "", false
}

// bracesRE matches anything an author may have meant as a placeholder.
var bracesRE = regexp.MustCompile(`\{\{[^{}]*\}\}`)

// placeholderKnown reports whether some event has the placeholder.
func placeholderKnown(name string) bool {
	switch name {
	case nameTenant, nameRun, nameWorkflow, nameNode, "trigger." + keyAssets:
		return true
	}
	path, ok := strings.CutPrefix(name, "trigger.")
	if !ok {
		return false
	}
	key, field, nested := strings.Cut(path, ".")
	if fields, isObject := triggerObjects[key]; isObject {
		return !nested || slices.Contains(fields, field)
	}
	return !nested && slices.Contains(triggerValues, key)
}

// unknownPlaceholders lists, once each, what is written like a placeholder
// in text but is none: it is sent as written.
func unknownPlaceholders(text string) []string {
	var out []string
	for _, p := range bracesRE.FindAllString(text, -1) {
		m := placeholderRE.FindStringSubmatch(p)
		if (len(m) < 2 || !placeholderKnown(m[1])) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// placeholderWarnings tells the author of a notification step which names in
// its texts are not known (one warning for the step).
func placeholderWarnings(n *automationdom.Node) []Problem {
	if n.Config.NotificationType == "" {
		return nil
	}
	texts := make([]string, 0, 4)
	for _, key := range []string{"title", "body", keySeverity, keyLink} {
		s, _ := n.Config.NotificationConfig[key].(string)
		texts = append(texts, s)
	}
	unknown := unknownPlaceholders(strings.Join(texts, "\n"))
	if len(unknown) == 0 {
		return nil
	}
	return []Problem{{Code: "PLACEHOLDER_UNKNOWN", NodeKey: n.NodeKey,
		Message: "not a known name, sent as written: " + safetext.SingleLine(strings.Join(unknown, ", "), 300)}}
}

// objectText is "id: 1, title: x": the listed fields the object has.
func objectText(obj map[string]any, fields []string) (string, bool) {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		if s, ok := valueText(obj[f]); ok && s != "" {
			parts = append(parts, f+": "+s)
		}
	}
	return strings.Join(parts, ", "), len(parts) > 0
}

// assetNames is the names of the event's assets.
func assetNames(v any) (string, bool) {
	var names []string
	add := func(m map[string]any) {
		if s, ok := valueText(m["name"]); ok && s != "" {
			names = append(names, s)
		}
	}
	switch l := v.(type) {
	case []map[string]any:
		for _, m := range l {
			add(m)
		}
	case []any:
		for _, it := range l {
			if m, ok := it.(map[string]any); ok {
				add(m)
			}
		}
	}
	return strings.Join(names, ", "), len(names) > 0
}

// valueText writes a single value or a list of texts; false for anything
// else (an object is never written whole).
func valueText(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool, int, int32, int64:
		return fmt.Sprint(x), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case []string:
		return strings.Join(x, ", "), true
	case []any:
		parts := make([]string, 0, len(x))
		for _, it := range x {
			if s, ok := it.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", "), true
	}
	if r := reflect.ValueOf(v); r.Kind() == reflect.String { // a named text type
		return r.String(), true
	}
	return "", false
}
