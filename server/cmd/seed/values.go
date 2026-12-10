package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Style is how a generated row looks.
type Style int

const (
	// StyleMax fills every column with its largest allowed value.
	StyleMax Style = iota
	// StyleMin leaves every nullable column NULL and the rest minimal.
	StyleMin
	// StyleEdge uses an edge-case text (unicode, RTL, emoji, markup, injection-looking).
	StyleEdge
	// StylePlain is a realistic, boring value (used for retries and volume).
	StylePlain
)

// ValueGen produces column values as text literals (cast by the INSERT).
type ValueGen struct {
	Seed  int64
	Now   time.Time
	Vocab map[string][]string // "table.col" -> known values
	// IDs referenced by *_ids array columns ("assets" -> ids in the tenant)
	IDPools map[string][]string
}

// Gen is one generation request.
type Gen struct {
	Table   string
	Col     *Column
	Row     int
	Attempt int
	Style   Style
	Enums   map[string][]string
	// SystemKind: the table has a system/built-in flag, so its rows can be
	// platform rows (is_default is then forced off as well).
	SystemKind bool
}

var (
	reCategorical = regexp.MustCompile(`(^|_)(status|state|type|kind|source|severity|category|mode|level|role|priority|provider|method|format|outcome|result|phase|scope|visibility|tier|action|decision|channel|protocol|direction|verdict|class|stage|confidence|impact|likelihood|resolution|reason_code|event_type|operator|strategy|frequency|engine|plan|edition|unit|algorithm|purpose|trigger|lane|bucket|criticality|exposure|environment)$`)
	reFreeText    = regexp.MustCompile(`(^|_)(name|title|description|notes?|comments?|body|summary|message|reason|label|display_name|text|details?|remediation|recommendation|justification|content|subject|impact_text|rationale|question|answer|instructions|evidence_text)$`)
	reSecretish   = regexp.MustCompile(`(token|secret|password|passwd|private_key|api_key|key_hash|hash|digest|fingerprint|signature|sha256|nonce|salt|checksum)`)
)

var (
	// reSystemFlag names the columns that mark a row as the platform's own
	// (built-in, system, global, shared with every organization, run by the
	// platform). Sharing inside one organization (shared_with_org) is not one.
	reSystemFlag = regexp.MustCompile(`^((is_)?(system|builtin|built_in|global|platform)(_.*)?|is_shared)$`)
	// reMarkerCol names the columns whose value can say "platform-owned".
	reMarkerCol = regexp.MustCompile(`(^|_)(scope|visibility|ownership|owner_type|owner_kind|origin|level)$`)
	// platformMarkers are the values that put a row in the platform's hands.
	platformMarkers = map[string]bool{"instance": true, "platform": true, "system": true, "global": true, "builtin": true, "built_in": true}
)

// systemValue forces the columns that would make a generated row look like
// a platform row: every system/built-in/global/shared/platform flag is false,
// and is_default too on a table whose rows can be system rows (a system
// default applies to every organization). ok=false: no override.
func systemValue(g Gen) (any, bool) {
	c := g.Col
	if c.UDT != udtBool {
		return nil, false
	}
	if reSystemFlag.MatchString(c.Name) || (g.SystemKind && c.Name == "is_default") {
		return "false", true
	}
	return nil, false
}

// tenantLabels drops the platform marker values of a scope-like column
// (scope = 'instance', visibility = 'system'), keeping at least one value.
func tenantLabels(c *Column, labels []string) []string {
	if !reMarkerCol.MatchString(c.Name) {
		return labels
	}
	out := make([]string, 0, len(labels))
	for _, l := range labels {
		if !platformMarkers[strings.ToLower(l)] {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return labels
	}
	return out
}

// Value returns the literal for one column (nil = NULL). Never a value that
// marks the row as a platform row (systemValue, tenantLabels).
func (v *ValueGen) Value(g Gen) any {
	if val, ok := systemValue(g); ok {
		return val
	}
	val := v.value(g)
	if s, ok := val.(string); ok && reMarkerCol.MatchString(g.Col.Name) && platformMarkers[strings.ToLower(s)] {
		if !g.Col.NotNull {
			return nil
		}
		return seedWord
	}
	return val
}

func (v *ValueGen) value(g Gen) any {
	c := g.Col
	if g.Style == StyleMin && !c.NotNull {
		return nil
	}
	if g.Attempt >= 2 && !c.NotNull && !strings.HasSuffix(c.Name, "_id") {
		return nil
	}
	if val, ok := enumValue(g); ok {
		return val
	}
	plainish := g.Style == StylePlain || g.Attempt > 0
	if strings.HasPrefix(c.UDT, "_") {
		return v.array(g, plainish)
	}
	if f, ok := scalarGens[c.UDT]; ok {
		return f(v, g, plainish)
	}
	return v.text(g, plainish)
}

// enumValue picks a value of a pg enum type or a CHECK enumeration.
func enumValue(g Gen) (any, bool) {
	c := g.Col
	if labels, ok := g.Enums[c.UDT]; ok && len(labels) > 0 {
		labels = tenantLabels(c, labels)
		return labels[(g.Row+g.Attempt*3+colHash(c.Name))%len(labels)], true
	}
	enum := tenantLabels(c, c.Enum)
	switch {
	case len(enum) > 0 && c.Subset:
		if g.Style == StyleMin || g.Attempt > 0 {
			return "{}", true
		}
		return pqArray(enum[:1+(g.Row%len(enum))]), true
	case len(enum) > 0:
		return enum[(g.Row+g.Attempt)%len(enum)], true
	}
	return nil, false
}

type scalarGen func(v *ValueGen, g Gen, plain bool) any

var scalarGens = map[string]scalarGen{
	udtBool:        func(_ *ValueGen, g Gen, _ bool) any { return strconv.FormatBool((g.Row+g.Attempt)%2 == 0) },
	udtUUID:        func(v *ValueGen, g Gen, _ bool) any { return v.uuid(g.Table, g.Col.Name, g.Row, g.Attempt) },
	udtInt2:        func(v *ValueGen, g Gen, _ bool) any { return v.number(g) },
	udtInt4:        func(v *ValueGen, g Gen, _ bool) any { return v.number(g) },
	udtInt8:        func(v *ValueGen, g Gen, _ bool) any { return v.number(g) },
	"numeric":      func(v *ValueGen, g Gen, _ bool) any { return v.number(g) },
	"float4":       func(v *ValueGen, g Gen, _ bool) any { return v.number(g) },
	"float8":       func(v *ValueGen, g Gen, _ bool) any { return v.number(g) },
	udtTimestamptz: func(v *ValueGen, g Gen, p bool) any { return v.timeVal(g, p) },
	udtTimestamp:   func(v *ValueGen, g Gen, p bool) any { return v.timeVal(g, p) },
	kDate:          func(v *ValueGen, g Gen, p bool) any { return v.timeVal(g, p) },
	kTime:          func(_ *ValueGen, g Gen, _ bool) any { return []string{"23:59:59", "00:00:00", "09:30:00"}[g.Row%3] },
	"interval": func(_ *ValueGen, g Gen, _ bool) any {
		return []string{"1 day", "00:00:01", "365 days", "2 hours"}[g.Row%4]
	},
	"inet": func(_ *ValueGen, g Gen, _ bool) any {
		if g.Row%3 == 2 {
			return IPv6(g.Row)
		}
		return IPv4(g.Row + colHash(g.Table))
	},
	"cidr": func(_ *ValueGen, g Gen, _ bool) any {
		if g.Row%3 == 2 {
			return "2001:db8:" + strconv.FormatInt(int64(g.Row%65535), 16) + "::/48"
		}
		return []string{"192.0.2.0/24", "198.51.100.0/25", "203.0.113.128/26"}[g.Row%3]
	},
	"jsonb":    func(v *ValueGen, g Gen, p bool) any { return v.jsonVal(g, p) },
	"json":     func(v *ValueGen, g Gen, p bool) any { return v.jsonVal(g, p) },
	"bytea":    func(_ *ValueGen, _ Gen, _ bool) any { return `\x7365656466756c6c` },
	"tsvector": func(_ *ValueGen, _ Gen, _ bool) any { return seedWord },
}

func isIntType(u string) bool { return u == udtInt2 || u == udtInt4 || u == udtInt8 }

func colHash(s string) int {
	h := 0
	for _, r := range s {
		h = (h*31 + int(r)) & 0xffff
	}
	return h
}

func (v *ValueGen) uuid(table, col string, row, attempt int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d/%s/%s/%d/%d/%d", v.Seed, table, col, row, attempt, v.Now.UnixNano()/int64(time.Hour*24*365))))
	u, _ := uuid.FromBytes(sum[:16])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return u.String()
}

func (v *ValueGen) number(g Gen) string {
	c := g.Col
	lo, hi := 0.0, 1000.0
	switch c.UDT {
	case udtInt2:
		hi = 32767
	case udtInt4:
		hi = 2147483647
	case udtInt8:
		hi = 9007199254740991
	}
	name := c.Name
	switch {
	case strings.Contains(name, "port"):
		hi = 65535
	case strings.Contains(name, "score") || strings.Contains(name, "percent") || strings.Contains(name, "pct"):
		hi = 100
	case strings.Contains(name, "epss") || strings.Contains(name, "probability") || strings.Contains(name, "ratio"):
		hi = 1
	case strings.Contains(name, "cvss"):
		hi = 10
	}
	if c.Min != nil {
		lo = *c.Min
	}
	if c.Max != nil {
		hi = *c.Max
	}
	lo, hi = rateAndCounterBounds(name, c.UDT, lo, hi)
	if c.UDT == "numeric" && hi > 1e6 {
		hi = 999999
	}
	var x float64
	switch {
	case g.Style == StyleMax && g.Attempt == 0:
		x = hi
	case g.Style == StyleMin && g.Attempt == 0:
		x = lo
	default:
		span := hi - lo
		if span > 5000 {
			span = 5000
		}
		x = lo + math.Mod(float64(g.Row*37+g.Attempt*11+colHash(name)), span+1)
	}
	if isIntType(c.UDT) {
		return strconv.FormatInt(int64(x), 10)
	}
	if g.Style == StyleEdge && x < hi {
		x += 0.5
	}
	return strconv.FormatFloat(x, 'f', -1, 64)
}

// Run counters: a part (successful_runs, failed_runs, ...) is at most
// runPartMax and a total at least runTotalMin, so the parts of one row never
// add up to more than its total, however many parts a table has.
const (
	runPartMax  = 250
	runTotalMin = 4 * runPartMax
)

// rateAndCounterBounds narrows the range of rate and run-counter columns
// whose relation a single-column CHECK cannot express (or that have no CHECK):
// a fractional *_rate is a share in 0..1, never a percentage, and run counters
// stay consistent with their total.
func rateAndCounterBounds(name, udt string, lo, hi float64) (float64, float64) {
	switch {
	case strings.HasSuffix(name, "_rate") && !isIntType(udt):
		return math.Max(lo, 0), math.Min(hi, 1)
	case name == "total_runs":
		return math.Max(lo, runTotalMin), math.Max(hi, runTotalMin)
	case strings.HasSuffix(name, "_runs"):
		return math.Max(lo, 0), math.Min(hi, runPartMax)
	}
	return lo, hi
}

func (v *ValueGen) timeVal(g Gen, plain bool) string {
	t := v.Now.Add(-time.Duration(g.Row*37+1) * 24 * time.Hour)
	if !plain {
		switch g.Style {
		case StyleMax:
			t = time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
		case StyleMin:
			t = time.Date(1970, 1, 1, 0, 0, 1, 0, time.UTC)
		case StyleEdge:
			if g.Row%4 == 3 {
				t = v.Now.Add(time.Duration(g.Row) * 30 * 24 * time.Hour) // future
			}
		}
	}
	if g.Col.UDT == kDate {
		return t.Format("2006-01-02")
	}
	return t.Format(time.RFC3339Nano)
}

func (v *ValueGen) jsonVal(g Gen, plain bool) string {
	c := g.Col
	isArray := strings.HasPrefix(strings.TrimSpace(c.Default), "'[") || regexp.MustCompile(`(^|_)(tags|items|list|ids|entries|steps|values|labels|references|refs|urls|cwes|cves|targets|hosts|ports|paths|aliases|history)$`).MatchString(c.Name)
	if vals := v.Vocab[g.Table+"."+c.Name]; len(vals) > 0 && (plain || g.Style == StylePlain) {
		return vals[g.Row%len(vals)]
	}
	if g.Style == StyleMin {
		if isArray {
			return "[]"
		}
		return "{}"
	}
	nested := map[string]any{"level": 8, modNote: EdgeText(g.Row, 0)}
	for i := 7; i >= 1; i-- {
		nested = map[string]any{"level": i, scopeChild: nested}
	}
	obj := map[string]any{
		seedWord: true,
		kText:    EdgeText(g.Row+1, 0),
		kNumber:  g.Row,
		"nested": nested,
		"list":   []any{"a", 1, true, nil, map[string]any{"k": "v"}},
	}
	var b []byte
	if isArray {
		b, _ = json.Marshal([]any{"seedfull-" + strconv.Itoa(g.Row), EdgeText(g.Row, 80)})
	} else {
		b, _ = json.Marshal(obj)
	}
	return string(b)
}

func (v *ValueGen) array(g Gen, plain bool) any {
	c := g.Col
	elem := strings.TrimPrefix(c.UDT, "_")
	switch elem {
	case udtUUID:
		pool := v.IDPools[strings.TrimSuffix(c.Name, "_ids")+"s"]
		if len(pool) == 0 {
			if g.Style == StyleMin {
				return "{}"
			}
			return pqArray([]string{v.uuid(g.Table, c.Name, g.Row, g.Attempt)})
		}
		n := 1 + g.Row%3
		if g.Style == StyleMax {
			n = len(pool)
			if n > 20 {
				n = 20
			}
		}
		out := make([]string, 0, n)
		for i := 0; i < n && i < len(pool); i++ {
			out = append(out, pool[(g.Row+i)%len(pool)])
		}
		return pqArray(out)
	case udtInt4, udtInt8, udtInt2:
		return "{1,2,3}"
	case "cidr", "inet":
		return "{192.0.2.0/24,2001:db8::/48}"
	default:
		if g.Style == StyleMin {
			return "{}"
		}
		if vals := v.Vocab[g.Table+"."+c.Name]; len(vals) > 0 {
			return pqArray(vals[:min(len(vals), 1+g.Row%3)])
		}
		if plain {
			return pqArray([]string{"seedfull-" + strconv.Itoa(g.Row), "alpha"})
		}
		return pqArray([]string{EdgeText(g.Row, 60), "plain", "<b>tag</b>"})
	}
}

func pqArray(s []string) string {
	val, _ := pq.Array(s).Value()
	str, _ := val.(string)
	return str
}

func (v *ValueGen) text(g Gen, plain bool) any {
	c := g.Col
	limit := c.MaxLen
	if c.CheckMx > 0 && (limit == 0 || c.CheckMx < limit) {
		limit = c.CheckMx
	}
	name := c.Name
	row := g.Row + g.Attempt*1000
	if c.Pattern != "" {
		if s := GenFromRegex(c.Pattern, row); s != "" {
			return s
		}
	}
	if vals := v.Vocab[g.Table+"."+name]; len(vals) > 0 && (reCategorical.MatchString(name) || plain) {
		return Truncate(vals[(g.Row+g.Attempt)%len(vals)], limit)
	}
	if lit := defaultLiteral(c.Default); lit != "" && reCategorical.MatchString(name) {
		return Truncate(lit, limit)
	}
	for _, r := range textRules {
		if r.match(name) {
			return Truncate(r.gen(g, row), limit)
		}
	}
	if reCategorical.MatchString(name) {
		return Truncate(seedWord, limit)
	}
	if reFreeText.MatchString(name) {
		return freeText(g, name, row, limit, plain)
	}
	return Truncate(fmt.Sprintf("seedfull-%s-%d", name, row), limit)
}

func freeText(g Gen, name string, row, limit int, plain bool) string {
	if plain {
		return Truncate(fmt.Sprintf("Seedfull %s %s %d", strings.ReplaceAll(g.Table, "_", " "), name, row), limit)
	}
	switch g.Style {
	case StyleMax:
		n := limit
		if n == 0 {
			n = 4000
		}
		return MaxText(n)
	case StyleMin:
		return ""
	default:
		return Truncate(EdgeText(g.Row, 0)+" #"+strconv.Itoa(row), limit)
	}
}

type textRule struct {
	match func(name string) bool
	gen   func(g Gen, row int) string
}

func has(subs ...string) func(string) bool {
	return func(n string) bool {
		for _, s := range subs {
			if strings.Contains(n, s) {
				return true
			}
		}
		return false
	}
}

func suffix(subs ...string) func(string) bool {
	return func(n string) bool {
		for _, s := range subs {
			if strings.HasSuffix(n, s) {
				return true
			}
		}
		return false
	}
}

func anyOf(fs ...func(string) bool) func(string) bool {
	return func(n string) bool {
		for _, f := range fs {
			if f(n) {
				return true
			}
		}
		return false
	}
}

func equals(names ...string) func(string) bool {
	return func(n string) bool {
		for _, x := range names {
			if n == x {
				return true
			}
		}
		return false
	}
}

// textRules map column names to realistic synthetic values; first match wins.
var textRules = []textRule{
	{has(kEmail), func(g Gen, row int) string { return Email(strings.ReplaceAll(g.Table, "_", "-"), row) }},
	{anyOf(suffix("url", "uri"), has("endpoint", "webhook")), func(g Gen, row int) string {
		return fmt.Sprintf("https://%s/seedfull/%s?row=%d&q=%%3Cx%%3E", Host("app", row), g.Table, row)
	}},
	{anyOf(has("domain", "host", "fqdn"), equals("cname"), suffix("_dns")), func(_ Gen, row int) string { return Host("h", row) }},
	{anyOf(equals("ip", "address"), suffix("_ip"), has("ip_address")), func(_ Gen, row int) string { return IPv4(row) }},
	{has("cve"), func(_ Gen, row int) string { return fmt.Sprintf("CVE-2099-%05d", 10000+row) }},
	{has("cwe"), func(_ Gen, row int) string { return fmt.Sprintf("CWE-%d", 79+row%20) }},
	{has("purl"), func(g Gen, row int) string { return fmt.Sprintf("pkg:npm/seedfull-lib-%d@1.%d.0", row, g.Row) }},
	{has("cpe"), func(_ Gen, row int) string { return fmt.Sprintf("cpe:2.3:a:seedfull:lib%d:1.0:*:*:*:*:*:*:*", row) }},
	{has(kVersion), func(g Gen, _ int) string { return fmt.Sprintf("1.%d.%d", g.Row, g.Attempt) }},
	{reSecretish.MatchString, func(g Gen, row int) string {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s.%s.%d", g.Table, g.Col.Name, row)))
		return hex.EncodeToString(sum[:])
	}},
	{suffix(kPath, "file", "filename"), func(g Gen, row int) string { return fmt.Sprintf("/srv/seedfull/%s/file-%d.txt", g.Table, row) }},
	{has("country"), func(Gen, int) string { return "VN" }},
	{anyOf(has("locale", "language"), equals("lang")), func(g Gen, _ int) string { return []string{"vi", "en"}[g.Row%2] }},
	{anyOf(has("timezone"), equals("tz")), func(Gen, int) string { return "Asia/Ho_Chi_Minh" }},
	{has("color"), func(Gen, int) string { return "#0A1628" }},
	{has("mime", "content_type"), func(Gen, int) string { return "application/json" }},
	{has("phone"), func(Gen, int) string { return "+1-202-555-0100" }},
	{anyOf(has("slug", "identifier"), suffix("_key", kCode, "_ref"), equals("key", "external_id")), func(g Gen, row int) string {
		return fmt.Sprintf("seedfull-%s-%d", strings.ReplaceAll(g.Col.Name, "_", "-"), row)
	}},
}

var reDefaultLit = regexp.MustCompile(`^'([^']*)'::`)

func defaultLiteral(def string) string {
	if m := reDefaultLit.FindStringSubmatch(def); m != nil {
		return m[1]
	}
	return ""
}
