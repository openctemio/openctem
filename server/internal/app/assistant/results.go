package assistant

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// What happens to a tool result before the model reads it: fields above the
// organization's data class are dropped by name, identifying values are
// masked, and the ids and numbers in it are remembered so the answer can be
// checked against them.

// restrictedFields are raw evidence, code and the pentest write-up. They are
// dropped from a result unless the ceiling is restricted.
var restrictedFields = map[string]bool{
	"evidence": true, "evidences": true, "raw": true, "raw_output": true, "raw_data": true,
	"request": true, "response": true, "http_request": true, "http_response": true,
	"raw_request": true, "raw_response": true,
	"snippet": true, "context_snippet": true, "code_snippet": true, "code": true, "code_flows": true, "poc": true, "poc_code": true,
	"steps_to_reproduce": true, "business_impact": true, "technical_impact": true,
	"rules_of_engagement": true, "source_metadata": true,
}

// noiseFields never help an answer: links are built by the server, and the
// notice addresses external clients.
var noiseFields = map[string]bool{"console_url": true, "console_list": true, "notice": true, "tenant_id": true}

// hostFields and userFields hold names the pattern detectors cannot
// recognize; they are masked wherever they appear. For "name" see seedName.
var (
	hostFields = map[string]bool{"asset_name": true, "hostname": true, "host": true}
	userFields = map[string]bool{
		"owner_name": true, "assignee_name": true, "assigned_to_name": true, "user_name": true,
		"created_by_name": true, "lead_name": true, "full_name": true, "display_user": true,
	}
	orgFields = map[string]bool{"client_name": true, "client": true}
)

// listTypes maps the array or object a record sits in to its type.
var listTypes = map[string]string{
	"findings": RefFinding, "top": RefFinding, "finding": RefFinding,
	"assets": RefAsset, "candidates": RefAsset, "asset": RefAsset, "overview": RefAsset,
	"campaigns": RefCampaign, "campaign": RefCampaign,
	"scans": RefScan, "sensors": RefSensor, "help": RefHelp,
}

// rootTypes maps a single-record tool to the type of its record.
var rootTypes = map[string]string{
	"get_finding": RefFinding, "get_pentest_finding": RefFinding,
	"get_asset": RefAsset, "get_campaign": RefCampaign,
}

// idFields maps a field that names another record to that record's type.
var idFields = map[string]string{
	"finding_id": RefFinding, "asset_id": RefAsset, "campaign_id": RefCampaign,
	"cve": RefVulnerability, "cve_id": RefVulnerability,
}

var (
	uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	cveRE  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	// numberRE finds numbers as people write them, with grouping and decimals.
	numberRE = regexp.MustCompile(`\d+(?:[.,]\d+)*`)
	// hostRE finds host names and addresses in a title.
	hostRE = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+`)
)

// seen is what one run read: the records with the names that give each one
// away (its title, its asset, the hosts in them), and the numbers.
type seen struct {
	names   map[Ref][]string
	order   []Ref
	numbers map[string]bool
}

func newSeen() *seen { return &seen{names: map[Ref][]string{}, numbers: map[string]bool{}} }

func (s *seen) add(r Ref, names ...string) {
	if r.Type == RefVulnerability {
		r.ID = strings.ToUpper(r.ID)
	}
	if !validRef(r) {
		return
	}
	if _, ok := s.names[r]; !ok {
		s.order = append(s.order, r)
		s.names[r] = nil
	}
	for _, n := range names {
		for _, n := range append([]string{n}, hostRE.FindAllString(n, -1)...) {
			if n = strings.ToLower(n); utf8.RuneCountInString(n) >= 4 && !slices.Contains(s.names[r], n) {
				s.names[r] = append(s.names[r], n)
			}
		}
	}
}

// namedIn reports whether text (lower case) gives the record away.
func (s *seen) namedIn(r Ref, text string) bool {
	return strings.Contains(text, strings.ToLower(r.ID)) ||
		slices.ContainsFunc(s.names[r], func(n string) bool { return strings.Contains(text, n) })
}

func (s *seen) addNumbers(text string) {
	for _, n := range numberRE.FindAllString(text, -1) {
		s.numbers[canonicalNumber(n)] = true
	}
}

// validRef reports a ref whose id has its type's shape.
func validRef(r Ref) bool {
	switch r.Type {
	case RefFinding, RefAsset, RefCampaign, RefScan, RefSensor:
		return uuidRE.MatchString(r.ID)
	case RefVulnerability:
		return cveRE.MatchString(r.ID)
	case RefHelp:
		return r.ID != "" && len(r.ID) <= 200
	}
	return false
}

// canonicalNumber drops grouping, so 1,234 and 1.234 and 1234 are one number,
// and trailing zeros of a decimal.
func canonicalNumber(n string) string {
	parts := strings.FieldsFunc(n, func(r rune) bool { return r == '.' || r == ',' })
	grouped := len(parts) > 1 && len(parts[0]) <= 3
	for _, p := range parts[1:] {
		grouped = grouped && len(p) == 3
	}
	if grouped {
		return strings.TrimLeft(strings.Join(parts, ""), "0")
	}
	n = strings.ReplaceAll(n, ",", ".")
	if strings.Count(n, ".") == 1 {
		n = strings.TrimRight(strings.TrimRight(n, "0"), ".")
	}
	if t := strings.TrimLeft(n, "0"); t != "" && t[0] != '.' {
		return t
	}
	return n
}

// prepared is a tool result ready for the model.
type prepared struct {
	text string // masked JSON
	rows int    // records or total the result reports, for the progress line
	// part: more rows match than the result holds. leftOut: the lists' default
	// left findings out of it.
	part, leftOut bool
	// read rows are in it, of total that match (0: the tool did not say);
	// capped: at least total match.
	read, total int
	capped      bool
	// empty: the tool looked and found nothing.
	empty bool
}

// visible is what a person sees of a text; it is what the model reads, what
// is masked and what the answer is checked against.
func visible(s string) string {
	seen, _ := safetext.CleanForModel(s)
	return seen
}

// prepareResult cleans, drops, remembers and masks one result.
func prepareResult(tool Tool, text string, ceiling aipolicy.Class, m *aimask.Masker, s *seen) (prepared, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return prepared{}, err
	}
	v = mapKeys(mapStrings(v, visible), visible)
	restrictedOK := aipolicy.ClassRestricted.AtMost(ceiling)
	v = dropFields(v, restrictedOK)
	collect(v, rootTypes[tool.Name], "", s, m)
	kept, err := marshal(v)
	if err != nil {
		return prepared{}, err
	}
	s.addNumbers(string(kept))
	rows, part, leftOut := countRows(v), isPart(v), leftOutByDefault(v)
	if tool.Class != aipolicy.ClassPublic {
		mask := maskFor(m, ceiling)
		// A key can come from a scanner too (the names in imported metadata).
		v = mapKeys(mapStrings(v, mask), mask)
	}
	masked, err := marshal(v)
	if err != nil {
		return prepared{}, err
	}
	p := prepared{text: string(masked), rows: rows, part: part, leftOut: leftOut}
	if root, ok := v.(map[string]any); ok && hasList(root["untrusted_data"]) {
		if total, ok := asNumber(root["total"]); ok {
			p.read, p.total, p.capped = rows, int(total), root["total_capped"] == true
			p.empty = total == 0 && rows == 0
		}
	}
	return p, nil
}

// maskFor masks text that can hold data up to limit. Restricted data is masked in
// full, whatever the policy leaves out.
func maskFor(m *aimask.Masker, limit aipolicy.Class) func(string) string {
	if aipolicy.ClassRestricted.AtMost(limit) {
		return m.MaskStrict
	}
	return m.MaskText
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	// HTML escaping stays on: "<" cannot appear in a result, so no text in it
	// can close the data fence.
	enc := json.NewEncoder(&b)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

// secretCodeFields are the match of a secret finding and the lines around it.
// They reach no model, whatever the ceiling (secret-finding-lines R15).
var secretCodeFields = map[string]bool{"snippet": true, "context_snippet": true, "code_snippet": true, "code": true}

func isSecretRecord(m map[string]any) bool {
	for _, k := range []string{"source", "finding_type"} {
		if s, _ := m[k].(string); strings.EqualFold(s, "secret") {
			return true
		}
	}
	return false
}

func dropFields(v any, restrictedOK bool) any {
	switch t := v.(type) {
	case map[string]any:
		secret := isSecretRecord(t)
		for k, val := range t {
			lk := strings.ToLower(k)
			if noiseFields[lk] || (!restrictedOK && restrictedFields[lk]) || (secret && secretCodeFields[lk]) {
				delete(t, k)
				continue
			}
			t[k] = dropFields(val, restrictedOK)
		}
	case []any:
		for i := range t {
			t[i] = dropFields(t[i], restrictedOK)
		}
	}
	return v
}

// collect records the ids and names in v and seeds the names the masker
// cannot recognize by shape. typ is the type of the record v is, if known.
func collect(v any, typ, key string, s *seen, m *aimask.Masker) {
	switch t := v.(type) {
	case []any:
		for _, it := range t {
			collect(it, typ, key, s, m)
		}
	case map[string]any:
		if typ != "" {
			if id, ok := t["id"].(string); ok {
				s.add(Ref{Type: typ, ID: id}, recordNames(t)...)
			}
			if name, ok := t["name"].(string); ok {
				seedName(m, typ, name)
			}
		}
		for k, val := range t {
			str, isStr := val.(string)
			if isStr {
				if rt, ok := idFields[k]; ok {
					s.add(Ref{Type: rt, ID: str})
				}
				switch {
				case hostFields[k]:
					m.Seed(aimask.ClassHost, str)
				case userFields[k]:
					m.Seed(aimask.ClassUser, str)
				case orgFields[k]:
					m.Seed(aimask.ClassOrg, str)
				}
				continue
			}
			child := listTypes[k]
			if child == "" && k == "untrusted_data" {
				child = typ // the wrapper of a single record
			}
			collect(val, child, k, s, m)
		}
	}
}

// seedName masks the name of a record: an asset or a sensor is called after a
// host, a scan often after a customer.
func seedName(m *aimask.Masker, typ, name string) {
	switch typ {
	case RefAsset, RefSensor:
		m.Seed(aimask.ClassHost, name)
	case RefScan:
		m.Seed(aimask.ClassOrg, name)
	}
}

// recordNames are the fields of a record a person would recognize it by.
func recordNames(t map[string]any) []string {
	var out []string
	for _, k := range []string{"display_title", "title", "name", "asset_name", "hostname"} {
		if n, ok := t[k].(string); ok {
			out = append(out, n)
		}
	}
	return out
}

// countRows is what a progress line says was read: the total the tool
// reports, else the length of its longest list.
func countRows(v any) int {
	best := 0
	var walk func(any, int)
	walk = func(v any, depth int) {
		switch t := v.(type) {
		case []any:
			best = max(best, len(t))
		case map[string]any:
			if depth < 2 {
				for _, val := range t {
					walk(val, depth+1)
				}
			}
		}
	}
	walk(v, 0)
	return best
}

// isPart reports a result that holds only some of the matching rows: a total
// above the rows listed, a capped total, or a section with more.
func isPart(v any) bool {
	root, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if root["total_capped"] == true {
		return true
	}
	if total, ok := asNumber(root["total"]); ok && hasList(root["untrusted_data"]) && total > float64(countRows(v)) {
		return true
	}
	return hasMore(v, 0)
}

func hasList(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, x := range m {
		if _, ok := x.([]any); ok {
			return true
		}
	}
	return false
}

func hasMore(v any, depth int) bool {
	m, ok := v.(map[string]any)
	if !ok || depth > 3 {
		return false
	}
	for k, x := range m {
		if (k == "more" && x == true) || hasMore(x, depth+1) {
			return true
		}
	}
	return false
}

func asNumber(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

// leftOutField names what a findings read left out by the lists' default, by
// kind and count.
const leftOutField = "left_out"

// leftOutClosed is the kind a list of open findings never held: the model
// reads its count, the note under the answer does not speak of it.
const leftOutClosed = "closed"

func leftOutByDefault(v any) bool {
	root, _ := v.(map[string]any)
	counts, _ := root[leftOutField].(map[string]any)
	for kind, c := range counts {
		if n, ok := asNumber(c); ok && n > 0 && kind != leftOutClosed {
			return true
		}
	}
	return false
}

func mapStrings(v any, f func(string) string) any {
	switch t := v.(type) {
	case string:
		return f(t)
	case []any:
		for i := range t {
			t[i] = mapStrings(t[i], f)
		}
	case map[string]any:
		for k, val := range t {
			t[k] = mapStrings(val, f)
		}
	}
	return v
}

// mapKeys applies f to every key.
func mapKeys(v any, f func(string) string) any {
	switch t := v.(type) {
	case []any:
		for i := range t {
			t[i] = mapKeys(t[i], f)
		}
	case map[string]any:
		return safetext.MapKeys(t, f, func(_ string, val any) any { return mapKeys(val, f) })
	}
	return v
}

// unmaskArgs puts the real values back into the arguments the model wrote.
// Arguments are checked first: an object, only the tool's own parameters
// (so never a tenant), and no placeholder this run did not issue.
func unmaskArgs(tool Tool, raw json.RawMessage, u *aimask.Unmasker) (json.RawMessage, string) {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var args map[string]any
	if err := dec.Decode(&args); err != nil {
		return nil, "args must be a JSON object"
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	_ = json.Unmarshal(tool.InputSchema, &schema)
	for k := range args {
		if _, ok := schema.Properties[k]; !ok {
			return nil, "unknown argument; use only the parameters listed for this tool"
		}
	}
	unknown := false
	out := mapStrings(args, func(s string) string {
		r, un := u.Unmask(s)
		unknown = unknown || len(un) > 0
		return r
	})
	if unknown {
		return nil, "an argument holds a placeholder that does not appear in the data"
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, "args must be a JSON object"
	}
	return b, ""
}

// clip cuts text to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
