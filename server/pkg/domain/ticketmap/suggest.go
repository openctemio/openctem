package ticketmap

import (
	"regexp"
	"strings"
)

// Derived attributes the suggestion rules map to tracker fields.
const (
	attrSourceKind   = "finding.source_kind"
	attrEnvironment  = "finding.environment"
	attrAssetSystems = "finding.asset_systems"
)

// Values of the derived enums.
//
//nolint:gochecknoglobals,goconst // static enums
var (
	sourceKindEnum = []string{"pentest", "red_team", "scanner", "ci", "attack_surface", "configuration", "retest", "threat_intel", "other"}
	// "test" covers UAT, test, QA and development environments.
	environmentEnum = []string{"production", "staging", "test"}
)

// Words naming the derived enum values in option names, normalized (lower
// case, no diacritics). The longest phrase wins, so "VA scan" is a scanner
// and not "other".
//
//nolint:gochecknoglobals,goconst // static word tables (data, not code)
var (
	sourceKindWords = map[string][]string{
		"pentest":        {"pentest", "pen test", "penetration", "kiem thu xam nhap", "danh gia xam nhap"},
		"red_team":       {"red team", "redteam", "doi do"},
		"scanner":        {"va scan", "va", "vulnerability scan", "vulnerability scanner", "scanner", "quet lo hong", "ra quet", "quet"},
		"ci":             {"ci scan", "ci", "ci cd", "sast", "sca", "pipeline", "devsecops", "secret scan", "code scan"},
		"attack_surface": {"attack surface", "easm", "asm", "be mat tan cong", "khao sat be mat", "be mat"},
		"configuration":  {"configuration", "config", "misconfiguration", "benchmark", "hardening", "cau hinh", "danh gia cau hinh"},
		"retest":         {"retest", "re test", "verification", "verify", "kiem chung", "xac minh", "tai kiem tra"},
		"threat_intel":   {"threat intel", "threat intelligence", "cti", "tinh bao", "tinh bao moi de doa"},
		"_other":         {"other", "others", "khac", "loai khac", "unknown", "misc"},
	}
	envWords = map[string][]string{
		"production": {"prod", "production", "prd", "live", "san xuat", "thuc te", "van hanh"},
		"staging":    {"staging", "stage", "stg", "preprod", "pre prod", "pre production", "tien san xuat"},
		"test":       {"uat", "test", "testing", "qa", "sit", "dev", "development", "kiem thu", "phat trien"},
	}
	// Option names a system multiselect falls back to when no code matches.
	newSystemWords = []string{"new system", "he thong moi", "other", "khac", "unknown"}
)

// systemOption reads "APP012/Name", "APP012 - Name" or "APP012: Name".
var systemOption = regexp.MustCompile(`^\s*([A-Za-z]{2,10}[-_]?\d{1,6})\s*[/:\-–]\s*(.+?)\s*$`)

// Reasons a suggestion gives, as message codes (the console words them).
const (
	SuggestTitle    = "title"    // the object's title, cut to the summary limit
	SuggestTemplate = "template" // a text built only from data the level allows
	SuggestName     = "name"     // the field name means the attribute
	SuggestValues   = "values"   // option names match the attribute's values
	SuggestCodes    = "codes"    // options start with system codes
	SuggestLink     = "link"     // a link back to the object
)

// Suggestion is a proposed row for one tracker field, with why it was chosen
// and, for choice fields, how many values found an option.
type Suggestion struct {
	Row    Row    `json:"row"`
	Reason string `json:"reason"`
	// Matched of Total values found an option (choice fields only). The
	// rest go to Fallback, when there is one.
	Matched  int    `json:"matched,omitempty"`
	Total    int    `json:"total,omitempty"`
	Fallback string `json:"fallback,omitempty"`
	// Strong suggestions are offered for optional fields too ("worth adding").
	Strong bool `json:"strong,omitempty"`
	score  int
}

// Suggest is the one suggestion rule: the best row for field f, ranked by
// synonym and name match, then by how many values find an option, and only
// with attributes the data level allows. Every caller (the field states, the
// auto-map, fitting a preset) uses it.
func Suggest(kind ObjectKind, f FieldMeta, level Minimization) (Suggestion, bool) {
	if level.rank() == 0 {
		level = MinSummary
	}
	target := Target{FieldID: f.ID, Name: CleanName(f.Name), Schema: f.Schema}
	if f.ID == summaryField {
		// Set once, on create: a site's automation may rewrite the summary
		// (a prefix, a key), and a later sync must not fight it.
		return Suggestion{Row: Row{Source: Source{Kind: SourceAttr, Attr: TitleAttr(kind)}, Target: target, Direction: DirOut, Sync: SyncCreate},
			Reason: SuggestTitle, Strong: true}, true
	}
	shape := shapeOf(f.Schema)
	if f.ID == descriptionField && shape == shapeText {
		// The full description when the level allows it, else the template.
		if a, ok := LookupAttr(kind, kind.prefix()+"description"); ok && level.Allows(a.Tier) {
			return Suggestion{Row: Row{Source: Source{Kind: SourceAttr, Attr: a.Path}, Target: target, Direction: DirOut, Sync: SyncAlways},
				Reason: SuggestName, Strong: true}, true
		}
		if templateAllowed(kind, DescriptionTemplate(kind), level) {
			return Suggestion{Row: Row{Source: Source{Kind: SourceTemplate, Template: DescriptionTemplate(kind)}, Target: target, Direction: DirOut, Sync: SyncAlways},
				Reason: SuggestTemplate, Strong: true}, true
		}
	}
	name := normalizeWords(f.Name)
	var best Suggestion
	found := false
	for _, h := range hints {
		if !hasShape(h.shapes, shape) {
			continue
		}
		phrase := longestPhrase(name, h.words)
		if phrase == 0 {
			continue
		}
		a, ok := LookupAttr(kind, h.attr)
		if !ok || !level.Allows(a.Tier) {
			continue
		}
		s, ok := suggestionFor(a, f, shape, target)
		if !ok {
			continue
		}
		// Choice fields rank by how many values find an option, then by
		// name; the others by the longest synonym in the name.
		s.score = phrase * 10
		if s.Total > 0 {
			s.score = 100*optionCoverage(s.Row.Transform, f.AllowedValues) + len(a.Enum)
		}
		// Strong: a whole-name match, or most values found an option.
		s.Strong = phrase >= len(name) || (s.Total > 0 && 2*s.Matched >= s.Total)
		if !found || s.score > best.score {
			best, found = s, true
		}
	}
	return best, found
}

// optionCoverage is the share (0-1, in tenths) of a field's options, the
// fallback left out, that some value maps to: the options a suggestion can
// actually fill. Ties go to the larger, more specific enum.
func optionCoverage(tr Transform, options []AllowedValue) int {
	used := map[string]bool{}
	for _, o := range tr.Map {
		used[o] = true
	}
	n := 0
	for _, o := range options {
		if o.Name != tr.Default {
			n++
		}
	}
	if n == 0 {
		return 0
	}
	return 10 * len(used) / n
}

// prefix is the attribute path prefix of an object kind.
func (k ObjectKind) prefix() string {
	if k == ObjectTask {
		return "task."
	}
	return "finding."
}

// longestPhrase returns the length of the longest word list entry found in
// name, 0 for none.
func longestPhrase(name string, words []string) int {
	best := 0
	for _, w := range words {
		if len(w) > best && matchesPhrase(name, w) {
			best = len(w)
		}
	}
	return best
}

// suggestionFor builds the row of attribute a for field f, or false when the
// types do not fit.
func suggestionFor(a Attribute, f FieldMeta, shape targetShape, target Target) (Suggestion, bool) {
	r := Row{Source: Source{Kind: SourceAttr, Attr: a.Path}, Target: target, Direction: DirOut, Sync: SyncAlways}
	s := Suggestion{Reason: SuggestName}
	switch shape {
	case shapeLabels:
		if a.Type != TypeList {
			return s, false
		}
		r.Transform = Transform{Kind: TransformList}
	case shapeText:
		switch a.Type {
		case TypeUser, TypeTable:
			return s, false
		case TypeList:
			r.Transform = Transform{Kind: TransformJoin, Separator: ", "}
		case TypeLink:
			s.Reason = SuggestLink
		}
	case shapeNumber:
		if a.Type != TypeNumber {
			return s, false
		}
	case shapeDate:
		if a.Type != TypeDate {
			return s, false
		}
		r.Transform = Transform{Kind: TransformDate}
	case shapeUser:
		if a.Type != TypeUser {
			return s, false
		}
		r.Transform = Transform{Kind: TransformUser}
		r.Sync = SyncCreate
	case shapeOption, shapeOptions:
		switch {
		case a.Type == TypeEnum:
			tr, ok := buildValueMap(a, f.AllowedValues)
			if !ok {
				return s, false
			}
			r.Transform = tr
			s.Reason, s.Matched, s.Total, s.Fallback = SuggestValues, len(tr.Map), len(a.Enum), tr.Default
		case a.Path == attrAssetSystems:
			tr, matched, total, ok := systemCodeMap(f.AllowedValues)
			if !ok {
				return s, false
			}
			r.Transform = tr
			s.Reason, s.Matched, s.Total, s.Fallback = SuggestCodes, matched, total, tr.Default
		default:
			return s, false
		}
	default:
		return s, false
	}
	s.Row = r
	return s, true
}

// systemCodeMap maps system codes (lower case) and system names (normalized)
// to options named "<code>/<name>". It needs most options to carry a code;
// the "new system" option is the fallback. Matched counts the options with a
// code, Total all options but the fallback.
func systemCodeMap(options []AllowedValue) (Transform, int, int, bool) {
	m := map[string]string{}
	fallback := ""
	coded, total := 0, 0
	for _, o := range options {
		name := CleanName(o.Name)
		if fallback == "" && longestPhrase(normalizeWords(name), newSystemWords) > 0 && !systemOption.MatchString(name) {
			fallback = o.Name
			continue
		}
		total++
		g := systemOption.FindStringSubmatch(name)
		if g == nil {
			continue
		}
		coded++
		code := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(g[1]))
		if _, dup := m[code]; !dup {
			m[code] = o.Name
		}
		if n := normalizeWords(g[2]); n != "" {
			if _, dup := m[n]; !dup {
				m[n] = o.Name
			}
		}
	}
	if total == 0 || 2*coded < total || len(m) > MaxValueMapSize {
		return Transform{}, 0, 0, false
	}
	return Transform{Kind: TransformValueMap, Map: m, Default: fallback}, coded, total, true
}

// isLevelEnum reports whether an enum is a severity-like scale, whose
// unmatched values fall to the nearest level.
//
//nolint:goconst // enum values and tag keys, read as a table
func isLevelEnum(a Attribute) bool {
	switch a.Path {
	case "finding.source", attrSourceKind, attrEnvironment:
		return false
	}
	return true
}

// SystemCodes returns the system codes and names a finding's asset carries,
// in the form systemCodeMap uses as keys: "system:<code>" tags as lower-case
// codes without separators, "app:<name>" / "application:<name>" tags as
// normalized names.
//
//nolint:goconst // enum values and tag keys, read as a table
func SystemCodes(tags []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, t := range tags {
		k, v, ok := strings.Cut(strings.TrimSpace(t), ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "system", "sys", "he-thong", "hethong":
			add(strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.TrimSpace(v))))
		case "app", "application":
			add(normalizeWords(v))
		}
	}
	return out
}

// Environment reads an asset's environment from its "environment" property
// or its tags ("env:prod", "environment:staging", or a bare "uat"), as one
// of environmentEnum; "" when none is known.
//
//nolint:goconst // enum values and tag keys, read as a table
func Environment(property string, tags []string) string {
	if e := envOf(property); e != "" {
		return e
	}
	for _, t := range tags {
		v := t
		if k, val, ok := strings.Cut(t, ":"); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			if k != "env" && k != "environment" {
				continue
			}
			v = val
		}
		if e := envOf(v); e != "" {
			return e
		}
	}
	return ""
}

func envOf(s string) string {
	n := normalizeWords(s)
	if n == "" {
		return ""
	}
	for _, e := range environmentEnum {
		for _, w := range envWords[e] {
			if n == w {
				return e
			}
		}
	}
	return ""
}

// FindingSourceKind is the kind of work that found a finding, from its source and
// tags (a "retest" tag marks a retest).
//
//nolint:goconst // enum values and tag keys, read as a table
func FindingSourceKind(source string, tags []string) string {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), "retest") {
			return "retest"
		}
	}
	switch source {
	case "pentest":
		return "pentest"
	case "red_team":
		return "red_team"
	case "va", "dast":
		return "scanner"
	case "sast", "sca", "secret", "iac", "container", "sarif":
		return "ci"
	case "easm":
		return "attack_surface"
	case "cspm":
		return "configuration"
	case "threat_intel":
		return "threat_intel"
	}
	return "other"
}
