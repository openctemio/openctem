package audit

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"

	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The console shows the recorded values of every audit event. Most writers
// record them through DiffChanges, others put a snapshot of the object there.
// MaskChanges is the one rule for all of them: it runs when an event is
// recorded, and again when one is read (list, export), because rows from
// before it may hold a value a writer should have left out. The stored row,
// and with it the hash chain, is never touched by a read.

// HiddenValue stands for a secret inside a recorded value, or for one that is
// the same before and after.
const HiddenValue = "[hidden]"

// MaskChanges returns the changes without secrets: a value whose name marks it
// as a secret, credentials recognizable by their form, and the parts of a URL
// that can carry one. c is not modified.
func MaskChanges(c *auditdom.Changes) *auditdom.Changes {
	if c == nil {
		return nil
	}
	out := &auditdom.Changes{}
	if c.Before != nil {
		out.Before = make(map[string]any, len(c.Before))
	}
	if c.After != nil {
		out.After = make(map[string]any, len(c.After))
	}
	for k, before := range c.Before {
		out.Before[k] = maskRecorded(lastSegment(k), before)
		if _, both := c.After[k]; !both && out.Before[k] == any(HiddenValue) {
			out.Before[k] = RedactedChange
		}
	}
	for k, after := range c.After {
		out.After[k] = maskRecorded(lastSegment(k), after)
		before, both := c.Before[k]
		if !both && out.After[k] == any(HiddenValue) {
			out.After[k] = RedactedChange
		}
		// Only a hidden part differs: say that it changed.
		if both && !sameJSON(before, after) && sameJSON(out.Before[k], out.After[k]) {
			out.Before[k], out.After[k] = RedactedChange, RedactedChange
		}
	}
	return out
}

func sameJSON(a, b any) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// modeWords are values of a setting whose name mentions a secret ("secrets:
// block"). They say what is done, never what the secret is.
var modeWords = []string{
	"allow", "auto", "block", "deny", "disabled", "enabled", "fail", "ignore", "inherit", "none", "off", "on", "report", "warn",
	"info", "low", "medium", "high", "critical",
}

// maskRecorded masks one recorded value under its field name.
func maskRecorded(name string, v any) any {
	switch val := v.(type) {
	case nil, bool:
		return val
	case string:
		if IsSecretField(name) && val != "" && val != RedactedChange && !slices.Contains(modeWords, val) {
			return HiddenValue
		}
		return maskText(name, val)
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i], _ = maskRecorded(name, item).(string)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = maskRecorded(name, item)
		}
		return out
	case map[string]any:
		return maskObject(val)
	}
	if k := reflect.TypeOf(v).Kind(); k != reflect.Struct && k != reflect.Map && k != reflect.Slice && k != reflect.Pointer && k != reflect.Array && k != reflect.String {
		if IsSecretField(name) {
			return HiddenValue
		}
		return v // a number
	}
	// A typed value: masked as the JSON it is stored as.
	raw, err := json.Marshal(v)
	if err != nil {
		return HiddenValue
	}
	var generic any
	if json.Unmarshal(raw, &generic) != nil {
		return HiddenValue
	}
	return maskRecorded(name, generic)
}

// pairNames are the members that hold the name of the "value" beside them.
var pairNames = []string{"name", "key", "header"}

// maskObject masks the members of an object. A pair such as {"name":
// "X-Api-Key", "value": "..."} names its secret in a value.
func maskObject(m map[string]any) map[string]any {
	named := false
	for _, k := range pairNames {
		if s, ok := m[k].(string); ok && IsSecretField(s) {
			named = true
		}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if named && (k == "value" || k == "values") {
			out[k] = HiddenValue
			continue
		}
		// "key" and "header" beside a value hold a name, not a secret.
		if _, pair := m["value"]; pair && k != "name" && slices.Contains(pairNames, k) {
			out[k] = v
			continue
		}
		out[k] = maskRecorded(k, v)
	}
	return out
}

var (
	recordedURLRE = regexp.MustCompile(`https?://[^\s"'<>]+`)
	jsonNameRE    = regexp.MustCompile(`"([^"\\]{1,64})"\s*:\s*`)
	namedSecretRE = regexp.MustCompile(`"(?:name|key|header)"\s*:\s*"([^"\\]{1,64})"`)

	// Credentials by their form, beside those safetext knows: this platform's
	// own, a few common ones, and a JSON Web Token that was cut short.
	recordedTokenREs = []*regexp.Regexp{
		regexp.MustCompile(`\boct(?:s|e|ci|m_at|m_rt|m_dc|_scim)?_[A-Za-z0-9_-]{16,}`),
		regexp.MustCompile(`\b(?:rda_|whsec_|oc-cmd-|glpat-|npm_|hvs\.|dop_v1_|sk-|(?:sk|rk)_(?:live|test)_)[A-Za-z0-9+/=_-]{16,}`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){0,2}`),
	}
	longRunRE = regexp.MustCompile(`[A-Za-z0-9+_=-]{40,}`)
)

// maskText masks what is recognizable as a secret in a text.
func maskText(name, s string) string {
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		var v any
		if json.Unmarshal([]byte(t), &v) == nil {
			switch v.(type) {
			case map[string]any, []any:
				masked := maskRecorded(name, v)
				if raw, err := json.Marshal(masked); err == nil && !reflect.DeepEqual(masked, v) {
					return string(raw)
				}
				return s
			}
		} else {
			s = cutAtSecret(s)
		}
	}
	s = recordedURLRE.ReplaceAllStringFunc(s, func(u string) string { return maskURL(name, u) })
	s = safetext.RedactSecrets(s)
	for _, re := range recordedTokenREs {
		s = re.ReplaceAllString(s, HiddenValue)
	}
	return longRunRE.ReplaceAllStringFunc(s, func(run string) string {
		if looksRandom(run) {
			return HiddenValue
		}
		return run
	})
}

// cutAtSecret ends a cut JSON text before the first member that is, or names,
// a secret: where its value ends is no longer known.
func cutAtSecret(s string) string {
	end := -1
	for _, m := range jsonNameRE.FindAllStringSubmatchIndex(s, -1) {
		if IsSecretField(s[m[2]:m[3]]) {
			end = m[1]
			break
		}
	}
	for _, m := range namedSecretRE.FindAllStringSubmatchIndex(s, -1) {
		if IsSecretField(s[m[2]:m[3]]) && (end < 0 || m[1] < end) {
			end = m[1]
		}
	}
	if end < 0 {
		return s
	}
	return s[:end] + HiddenValue
}

// maskURL drops user info and query, and the path of an address whose path is
// itself the secret: an incoming webhook.
func maskURL(name, u string) string {
	u = logger.RedactURLs(u)
	low := strings.ToLower(name + " " + u)
	for _, w := range []string{"hook", "api.telegram.org", "logic.azure.com", "chat.googleapis.com"} {
		if !strings.Contains(low, w) {
			continue
		}
		start := strings.Index(u, "://") + len("://")
		if i := strings.IndexAny(u[start:], "/?#"); i >= 0 && len(u[start+i:]) > 1 {
			return u[:start+i] + "/" + HiddenValue
		}
	}
	return u
}

// looksRandom tells a long key from a digest (one case, hex) or a long name.
func looksRandom(run string) bool {
	var upper, lower, digit bool
	for _, r := range run {
		upper = upper || unicode.IsUpper(r)
		lower = lower || unicode.IsLower(r)
		digit = digit || unicode.IsDigit(r)
	}
	return upper && lower && digit
}
