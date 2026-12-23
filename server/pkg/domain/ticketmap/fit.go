package ticketmap

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// FitToProject fits a spec (usually a preset) to one destination's create
// screen, so a new profile starts as a draft that can be published:
//
//   - a row whose target field is not on the create screen is left out, and an
//     info note (row_left_out) says which and why;
//   - a required field without a mapping gets the row SuggestRows proposes for
//     it, when its name and type make the meaning clear. The row is marked
//     Suggested so the editor shows it as such until the admin accepts or
//     changes it; it still goes through Validate like any other row.
//
// A required field nothing fits stays unmapped (Validate reports
// required_unmapped). Nothing is invented: only catalog attributes are used.
func FitToProject(kind ObjectKind, s Spec, meta ProjectMeta) (Spec, []Issue) {
	var notes []Issue
	out := s
	out.Fields = make([]Row, 0, len(s.Fields))
	for _, r := range s.Fields {
		if _, ok := meta.Field(r.Target.FieldID); !ok {
			notes = append(notes, Issue{Severity: IssueInfo, Code: "row_left_out", RowID: r.ID, FieldID: r.Target.FieldID,
				Message: fmt.Sprintf("row for field %s left out: it is not on the %s create screen of %s", fieldLabel(r.Target), meta.IssueType, meta.ProjectKey),
				Params:  P{paramField: fieldLabel(r.Target), paramIssueType: meta.IssueType, paramProject: meta.ProjectKey}})
			continue
		}
		out.Fields = append(out.Fields, r)
	}
	for _, r := range requiredSuggestions(kind, out, meta) {
		if len(out.Fields) >= MaxRows {
			break
		}
		r.Suggested = true
		out.Fields = append(out.Fields, r)
	}
	return out, notes
}

// requiredSuggestions are the suggestions for required fields without an
// outbound row.
func requiredSuggestions(kind ObjectKind, s Spec, meta ProjectMeta) []Row {
	need := map[string]bool{}
	for _, f := range meta.Fields {
		// The summary is proposed too: without a row the title is sent, and
		// a visible row says so.
		if f.Required && !f.HasDefault && !alwaysSent[f.ID] {
			need[f.ID] = true
		}
	}
	for _, r := range s.Fields {
		if r.Direction.outbound() {
			delete(need, r.Target.FieldID)
		}
	}
	var out []Row
	for _, r := range SuggestRows(kind, s, meta) {
		if need[r.Target.FieldID] {
			out = append(out, r)
		}
	}
	return out
}

// hint maps words in a field name to an attribute for some field shapes.
// Words are normalized (lower case, no diacritics, đ → d), so English and
// Vietnamese names match either way they are typed.
type hint struct {
	words  []string
	shapes []targetShape
	attr   string
}

//nolint:gochecknoglobals,goconst // static table of words and attribute paths
var hints = []hint{
	{[]string{"finding source", "source kind", "nguon phat hien", "loai nguon", "source", "nguon"}, []targetShape{shapeOption}, attrSourceKind},
	{[]string{"environment", "target environment", "env", "moi truong", "moi truong muc tieu"}, []targetShape{shapeOption}, attrEnvironment},
	{[]string{"affected system", "system", "systems", "application", "he thong", "he thong bi anh huong", "ung dung"}, []targetShape{shapeOptions, shapeOption}, attrAssetSystems},
	{[]string{"link", "openctem link", "finding link", "lien ket", "duong dan phat hien"}, []targetShape{shapeText}, "finding.url"},
	{[]string{"remediation", "fix", "solution", "recommendation", "khac phuc", "giai phap", "khuyen nghi"}, []targetShape{shapeText}, "finding.fix_guidance"},
	{[]string{"references", "reference", "tham khao", "tai lieu tham khao"}, []targetShape{shapeText, shapeLabels}, "finding.cve_ids"},
	{[]string{"affected assets", "affected asset", "tai san bi anh huong"}, []targetShape{shapeText}, "finding.asset_name"},
	{[]string{"description", "mo ta"}, []targetShape{shapeText}, "finding.description"},
	{[]string{"cvss"}, []targetShape{shapeNumber}, "finding.cvss_score"},
	{[]string{"epss"}, []targetShape{shapeNumber}, "finding.epss_score"},
	{[]string{"cve"}, []targetShape{shapeLabels, shapeText}, "finding.cve_ids"},
	{[]string{"cwe"}, []targetShape{shapeLabels, shapeText}, "finding.cwe_ids"},
	{[]string{"severity", "muc do", "muc do nghiem trong"}, []targetShape{shapeOption, shapeText}, "finding.severity"},
	{[]string{"priority", "uu tien", "muc uu tien", "do uu tien"}, []targetShape{shapeOption}, attrPriorityClass},
	{[]string{"location", "location finding", "path", "url", "endpoint", "vi tri", "duong dan"}, []targetShape{shapeText}, "finding.location"},
	{[]string{"source", "nguon", "tool", "scanner", "cong cu"}, []targetShape{shapeOption}, "finding.source"},
	{[]string{"source", "nguon"}, []targetShape{shapeText}, "finding.source"},
	{[]string{"tool", "scanner", "cong cu"}, []targetShape{shapeText}, "finding.tool"},
	{[]string{"asset", "host", "component", "system", "affected", "application", "app", "server", "service",
		"he thong", "ung dung", "tai san", "may chu", "dich vu"}, []targetShape{shapeText}, "finding.asset_name"},
	{[]string{"due", "deadline", "sla", "han", "han xu ly", "ngay het han"}, []targetShape{shapeDate}, "finding.sla_deadline"},
	{[]string{"assignee", "owner", "nguoi xu ly", "nguoi phu trach"}, []targetShape{shapeUser}, "finding.assignee"},

	{[]string{"priority", "severity", "uu tien", "muc uu tien", "do uu tien", "muc do"}, []targetShape{shapeOption}, "task.priority"},
	{[]string{"due", "deadline", "han", "han xu ly", "ngay het han"}, []targetShape{shapeDate}, "task.due_date"},
	{[]string{"finding count", "findings", "so lo hong"}, []targetShape{shapeNumber}, "task.finding_count"},
	{[]string{"assignee", "owner", "nguoi xu ly", "nguoi phu trach"}, []targetShape{shapeUser}, "task.assignee"},
}

// SuggestRows proposes rows for unmapped fields by name and type (e.g. a
// number field called "CVSS" ← finding.cvss_score, an option field called
// "Mức độ" ← finding.severity with a value map built from its options).
// Suggestions are never published without the admin: the editor shows them
// and Validate checks them.
func SuggestRows(kind ObjectKind, s Spec, meta ProjectMeta) []Row {
	used := map[string]bool{}
	ids := map[string]bool{}
	for _, r := range s.Fields {
		used[r.Target.FieldID] = true
		ids[r.ID] = true
	}
	level := s.Minimization
	if level.rank() == 0 {
		level = MinSummary
	}
	var out []Row
	for _, f := range meta.Fields {
		if used[f.ID] || alwaysSent[f.ID] {
			continue
		}
		sug, ok := Suggest(kind, f, level)
		if !ok {
			continue
		}
		r := sug.Row
		r.ID = uniqueRowID("suggest-"+f.ID, ids)
		ids[r.ID] = true
		out = append(out, r)
		used[f.ID] = true
	}
	return out
}

// templateAllowed reports whether every path of a template is allowed at
// the data level.
func templateAllowed(kind ObjectKind, src string, level Minimization) bool {
	tpl, err := ParseTemplate(kind, src)
	if err != nil {
		return false
	}
	for _, p := range tpl.Paths() {
		if a, ok := LookupAttr(kind, p); !ok || !level.Allows(a.Tier) {
			return false
		}
	}
	return true
}

// Words naming each value of the enum attributes a suggestion maps to option
// fields, normalized. "_other" names the option unmatched values fall to.
//
//nolint:gochecknoglobals // static table
var (
	levelWords = map[string][]string{
		sevCritical: {"crit", "blocker", "highest", "urgent", "emergency", "very high",
			"nghiem trong", "rat nghiem trong", "khan cap", "rat cao", "cuc ky nghiem trong"},
		sevHigh:   {"major", "cao"},
		sevMedium: {"moderate", "normal", "trung binh", "vua"},
		sevLow:    {"minor", "thap"},
		sevInfo:   {"informational", "information", "lowest", "trivial", "none", "very low", "thong tin", "rat thap"},
	}
	//nolint:goconst // enum values as words
	sourceWords = map[string][]string{
		"sast":       {"sast", "static", "code scan", "source code", "ma nguon"},
		"sca":        {"sca", "dependency", "dependencies", "library", "libraries", "thu vien"},
		"dast":       {"dast", "dynamic", "web scan"},
		"secret":     {"secret", "secrets", "credential", "credentials", "bi mat"},
		"iac":        {"iac", "infrastructure as code"},
		"container":  {"container", "image", "docker"},
		"cspm":       {"cspm", "cloud"},
		"easm":       {"easm", "asm", "external", "attack surface"},
		"pentest":    {"pentest", "pen test", "penetration test", "penetration testing", "kiem thu xam nhap"},
		"bug_bounty": {"bug bounty", "bounty"},
		"red_team":   {"red team"},
		"manual":     {"manual", "thu cong"},
		"_other":     {"other", "others", "khac", "unknown", "misc"},
	}
	// defaultOrder is the level an unmatched value falls to, nearest first.
	defaultOrder = []string{sevMedium, sevLow, sevHigh, sevInfo, sevCritical}
)

// Severity levels as enum values (each also matches itself as a word).
const (
	sevCritical = "critical"
	sevHigh     = "high"
	sevMedium   = "medium"
	sevLow      = "low"
	sevInfo     = "info"
)

func enumWords(a Attribute) map[string][]string {
	switch a.Path {
	case "finding.source":
		return sourceWords
	case attrSourceKind:
		return sourceKindWords
	case attrEnvironment:
		return envWords
	}
	return levelWords
}

// buildValueMap matches a field's options to an enum attribute's values by
// name. It fails when no option matches any value. Values left unmatched go
// to the row's default: the option of the nearest level, or an "Other"
// option; Validate warns about them (value_map_default).
func buildValueMap(a Attribute, options []AllowedValue) (Transform, bool) {
	if a.Path == attrPriorityClass {
		return classValueMap(options)
	}
	words := enumWords(a)
	inEnum := map[string]bool{"_other": true}
	for _, e := range a.Enum {
		inEnum[e] = true
	}
	m := map[string]string{}
	for _, o := range options {
		v, ok := bestValue(normalizeWords(o.Name), words, inEnum)
		if !ok {
			continue
		}
		if _, set := m[v]; !set {
			m[v] = o.Name
		}
	}
	other, hasOther := m["_other"]
	delete(m, "_other")
	if len(m) == 0 {
		return Transform{}, false
	}
	tr := Transform{Kind: TransformValueMap, Map: m}
	missing := false
	for _, e := range a.Enum {
		if _, ok := m[e]; !ok {
			missing = true
		}
	}
	if missing {
		switch {
		case hasOther:
			tr.Default = other
		case isLevelEnum(a):
			for _, l := range defaultOrder {
				if o, ok := m[l]; ok {
					tr.Default = o
					break
				}
			}
		}
	}
	return tr, true
}

// attrPriorityClass is the attribute Jira's Priority reads: how soon to act
// (P0 to P3), not how bad the weakness is (severity).
const attrPriorityClass = "finding.priority_class"

// classWords are the words people use for the four priority classes, most
// urgent class first. Inside a class the word that comes first wins, whatever
// order the tracker lists its options in.
//
//nolint:gochecknoglobals // static table
var classWords = []struct {
	class string
	words []string
}{
	{"P0", []string{"highest", "blocker", sevCritical, "urgent", "emergency", "very high", "khan cap", "rat cao", "cuc ky nghiem trong"}},
	{"P1", []string{sevHigh, "major", "cao"}},
	{"P2", []string{sevMedium, "moderate", "normal", "trung binh", "vua"}},
	{"P3", []string{sevLow, "lowest", "minor", "trivial", "very low", "thap", "rat thap"}},
}

// classPick is an option offered for a priority class.
type classPick struct {
	name string
	rank int // 0 = named for its class, else 1 + the word's place in its list
	long int // length of the option's name, the shorter one wins a tie
}

func (p classPick) beats(o classPick) bool {
	if p.rank != o.rank {
		return p.rank < o.rank
	}
	if p.long != o.long {
		return p.long < o.long
	}
	return p.name < o.name
}

// optionClass is the class an option belongs to and how well: an option named
// P0 to P3 is that class (rank 0); otherwise the longest matching word of the
// lists decides, and inside a class the word that comes first.
func optionClass(name string) (string, int) {
	for _, w := range strings.Fields(name) {
		if len(w) == 2 && w[0] == 'p' && w[1] >= '0' && w[1] <= '3' {
			return strings.ToUpper(w), 0
		}
	}
	class, rank, bestLen := "", 0, 0
	for _, c := range classWords {
		for i, w := range c.words {
			if !matchesPhrase(name, w) {
				continue
			}
			if len(w) > bestLen || (len(w) == bestLen && c.class == class && 1+i < rank) {
				class, rank, bestLen = c.class, 1+i, len(w)
			}
		}
	}
	return class, rank
}

// fillClassGaps gives a class with no option of its own the option of the next
// more urgent class, or of the next less urgent one when none is above it.
func fillClassGaps(m map[string]string) {
	order := []string{"P0", "P1", "P2", "P3"}
	for i, c := range order {
		for j := i - 1; j >= 0 && m[c] == ""; j-- {
			m[c] = m[order[j]]
		}
	}
	for i := len(order) - 1; i >= 0; i-- {
		for j := i + 1; j < len(order) && m[order[i]] == ""; j++ {
			m[order[i]] = m[order[j]]
		}
	}
}

// classValueMap matches a project's options to the four priority classes. An
// option named P0 to P3 is that class and wins over the word lists. A class
// with no option of its own takes a neighbour's (fillClassGaps); the row
// carries no Otherwise value, so a finding with no class is sent without the
// field and the tracker applies its own default. The result does not depend on
// the order of the options.
func classValueMap(options []AllowedValue) (Transform, bool) {
	best := map[string]classPick{}
	for _, o := range options {
		name := normalizeWords(o.Name)
		class, rank := optionClass(name)
		if class == "" {
			continue
		}
		p := classPick{o.Name, rank, len(name)}
		if cur, ok := best[class]; !ok || p.beats(cur) {
			best[class] = p
		}
	}
	if len(best) == 0 {
		return Transform{}, false
	}
	m := map[string]string{}
	for c, p := range best {
		m[c] = p.name
	}
	fillClassGaps(m)
	return Transform{Kind: TransformValueMap, Map: m}, true
}

// bestValue returns the enum value whose words match the option name best
// (the longest phrase wins: "rất cao" is critical, not high).
func bestValue(option string, words map[string][]string, inEnum map[string]bool) (string, bool) {
	best, bestLen := "", 0
	keys := make([]string, 0, len(words))
	for k := range words {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, v := range keys {
		if !inEnum[v] {
			continue
		}
		for _, w := range append([]string{strings.ReplaceAll(v, "_", " ")}, words[v]...) {
			if len(w) > bestLen && matchesPhrase(option, w) {
				best, bestLen = v, len(w)
			}
		}
	}
	return best, best != ""
}

func hasShape(shapes []targetShape, s targetShape) bool {
	for _, x := range shapes {
		if x == s {
			return true
		}
	}
	return false
}

// matchesPhrase reports whether the normalized words of phrase appear in
// name as whole words, in order. A one-word phrase of four letters or more
// also matches the start of a word ("CVSSv3", "duedate").
func matchesPhrase(name, phrase string) bool {
	if phrase == "" || name == "" {
		return false
	}
	if strings.Contains(" "+name+" ", " "+phrase+" ") {
		return true
	}
	if len(phrase) >= 4 && !strings.Contains(phrase, " ") {
		for _, tok := range strings.Fields(name) {
			if strings.HasPrefix(tok, phrase) {
				return true
			}
		}
	}
	return false
}

// normalizeWords lower-cases s, removes diacritics (đ becomes d) and turns
// every run of other characters into one space.
func normalizeWords(s string) string {
	var b strings.Builder
	space := true
	for _, r := range norm.NFD.String(strings.ToLower(s)) {
		switch {
		case unicode.Is(unicode.Mn, r):
			continue
		case r == 'đ':
			r = 'd'
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

// uniqueRowID returns id (cut to the row id limit) or id with a number added,
// whichever is not taken.
func uniqueRowID(id string, taken map[string]bool) string {
	const maxID = 64
	if len(id) > maxID {
		id = id[:maxID]
	}
	if !taken[id] {
		return id
	}
	for n := 2; ; n++ {
		suffix := fmt.Sprintf("-%d", n)
		base := id
		if len(base)+len(suffix) > maxID {
			base = base[:maxID-len(suffix)]
		}
		if c := base + suffix; !taken[c] {
			return c
		}
	}
}
