// Package issuelink decides which findings are the same issue across tools
// without being one finding: a strong signal that is not an identity (two
// engines flag one SAST line with the same weakness, one secret value found in
// two files). Linked findings form a group shown together and counted once in
// the dashboard facts; each keeps its own status, SLA, ticket and task.
// https://github.com/openctemio/openctem/blob/develop/server/docs/architecture/deduplication.md
//
// Candidates are found only through server-computed keys (Keys); Plan turns
// the candidates of a batch into new links, under the caps and never against a
// person's unlink.
package issuelink

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Link rules.
const (
	RuleSASTOverlap = "sast_overlap"
	RuleSecretValue = "secret_value"
	RuleVulnAlias   = "vuln_alias"
	RuleVulnAsset   = "vuln_asset"
	RuleDASTScheme  = "dast_scheme"
	// RuleDASTSameCheck: two templates of one same-check family (curated
	// content, templatefact.Family) at the same URL template, method and
	// parameter names on the same asset.
	RuleDASTSameCheck = "dast_same_check"
)

// Key kinds.
const (
	KindSASTCWE     = "sast_cwe"
	KindSecretValue = "secret_value"
	KindVulnAsset   = "vuln_asset"
	KindDASTPoint   = "dast_point"
	// KindDASTCheck is the key of a DAST finding whose template is in a
	// same-check family; its locator is the template (rule).
	KindDASTCheck = "dast_check"
)

// KeyKinds lists every key kind. The key table is indexed by (tenant, kind,
// key), so reads by key name the kinds to use that index: a new kind belongs
// here and in chk_finding_link_keys_kind.
func KeyKinds() []string {
	return []string{KindSASTCWE, KindSecretValue, KindVulnAsset, KindDASTPoint, KindDASTCheck}
}

// HostLocator is the locator of a finding that is about the whole host.
const HostLocator = "host"

// Link states.
const (
	StateActive   = "active"
	StateUnlinked = "unlinked"
	StateReleased = "released"
)

// Caps. A key held by more findings than MaxHolders creates no new link (a
// test fixture secret in thousands of files is not one issue to triage); a
// group never grows beyond MaxMembers members.
const (
	MaxHolders = 200
	MaxMembers = 50
)

// Basis is the list of field names a rule compares (never values).
func Basis(rule string) []string {
	switch rule {
	case RuleSASTOverlap:
		return []string{"asset", "path", "line_range", "cwe"}
	case RuleSecretValue:
		return []string{"secret"}
	case RuleVulnAlias:
		return []string{"asset", "vuln"}
	case RuleVulnAsset:
		return []string{"asset", "vuln", "port"}
	case RuleDASTScheme:
		return []string{"asset", "rule", "method", "url", "params"}
	case RuleDASTSameCheck:
		return []string{"asset", "check_family", "method", "url", "params"}
	}
	return nil
}

// Finding is what the planner knows of a finding.
type Finding struct {
	ID        string
	AssetID   string
	Kind      string // identity kind: "sast", "secret", "network", "dast" or "sca"
	Rule      string
	Path      string
	CWEs      []string
	StartLine int
	EndLine   int
	// SecretHMAC is the per-tenant keyed hash of the raw secret (never a mask).
	SecretHMAC string
	// CVE is the canonical CVE id of a network, dast or sca finding, as its
	// identity key names it (aliases are resolved from the signed feed before
	// the key is built); "" when the key names no CVE. Locator is "port/proto"
	// or HostLocator.
	CVE     string
	Locator string
	// Method, URL and Params are a DAST finding's identity fields: the
	// upper-case method, the URL template and the comma-joined parameter
	// names, as its identity key names them.
	Method string
	URL    string
	Params string
	// Parameter is the weak parameter the identity key names ("query:id"),
	// "" when it names none. Two weak parameters of one address are two issues.
	Parameter string
	// Family is the same-check family of a DAST finding's rule (from the
	// template facts content), "" when its template is in none.
	Family    string
	CreatedAt time.Time
}

// Key is one candidate key of a finding.
type Key struct {
	Kind      string
	Key       string
	StartLine int
	EndLine   int
	Locator   string
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

var cweDigits = regexp.MustCompile(`^(?i:cwe)?[-_: ]?0*([0-9]{1,6})$`)

// NormalizeCWE returns "CWE-<n>" for "CWE-89", "cwe-089", "89", "CWE:89";
// "" for anything else.
func NormalizeCWE(s string) string {
	m := cweDigits.FindStringSubmatch(strings.TrimSpace(s))
	if len(m) < 2 || m[1] == "" {
		return ""
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return ""
	}
	return "CWE-" + strconv.Itoa(n)
}

// NormalizeCWEs normalizes, de-duplicates and sorts a CWE list.
func NormalizeCWEs(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, c := range in {
		if n := NormalizeCWE(c); n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func hashKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(strconv.Itoa(len(p))))
		h.Write([]byte{0x1e})
		h.Write([]byte(p))
		h.Write([]byte{0x1f})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// lineRange is the finding's line range; an unknown end is the start line.
func lineRange(f Finding) (int, int) {
	start, end := f.StartLine, f.EndLine
	if end < start {
		end = start
	}
	return start, end
}

// Keys returns the candidate keys of f: per CWE for a SAST finding with a
// path and a line, one for a secret with a keyed hash of its raw value, the
// vuln_asset key of a finding with a CVE, and the scheme-free point of a
// DAST finding on a default port. A secret known only by its mask has no
// key: masks are shared by unrelated secrets.
func Keys(f Finding) []Key {
	switch f.Kind {
	case "sast":
		start, end := lineRange(f)
		if f.AssetID == "" || f.Path == "" || start <= 0 || strings.TrimSpace(f.Rule) == "" {
			return nil
		}
		cwes := NormalizeCWEs(f.CWEs)
		if len(cwes) == 0 {
			return nil
		}
		out := make([]Key, 0, len(cwes))
		for _, c := range cwes {
			out = append(out, Key{Kind: KindSASTCWE, Key: hashKey(KindSASTCWE, f.AssetID, f.Path, c), StartLine: start, EndLine: end})
		}
		return out
	case "network", "sca":
		return vulnAssetKeys(f)
	case "dast":
		out := vulnAssetKeys(f)
		if k, ok := dastPointKey(f); ok {
			out = append(out, k)
		}
		if k, ok := dastCheckKey(f); ok {
			out = append(out, k)
		}
		return out
	case "secret":
		h := strings.TrimSpace(f.SecretHMAC)
		if h == "" {
			return nil
		}
		return []Key{{Kind: KindSecretValue, Key: hashKey(KindSecretValue, h)}}
	}
	return nil
}

// vulnAssetKeys is the vuln_asset key of a network, dast or sca finding with
// a CVE and a locator.
func vulnAssetKeys(f Finding) []Key {
	cve := strings.ToUpper(strings.TrimSpace(f.CVE))
	loc := strings.TrimSpace(f.Locator)
	if f.AssetID == "" || !cveID.MatchString(cve) || loc == "" {
		return nil
	}
	return []Key{{Kind: KindVulnAsset, Key: hashKey(KindVulnAsset, f.AssetID, cve), Locator: loc}}
}

// dastPointKey is the scheme-free key of a DAST finding whose URL template
// is http or https on the scheme's default port: the same check (rule and
// method) at the same host, path and parameter names. Its locator is the
// scheme, so the http and https views of one page share the key and differ
// in the locator. A URL with an explicit port has no such key: another port
// is another service, not the other scheme of the same page.
func dastPointKey(f Finding) (Key, bool) {
	rule := strings.TrimSpace(f.Rule)
	if f.AssetID == "" || rule == "" {
		return Key{}, false
	}
	u, err := url.Parse(strings.TrimSpace(f.URL))
	if err != nil || u.Host == "" || u.Port() != "" {
		return Key{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Key{}, false
	}
	point := strings.ToLower(u.Host) + u.EscapedPath()
	return Key{Kind: KindDASTPoint, Key: hashKey(KindDASTPoint, f.AssetID, rule, strings.ToUpper(strings.TrimSpace(f.Method)), point, f.paramsKey()), Locator: scheme}, true
}

// paramsKey is the parameter part of the DAST keys: the names of the address
// and the weak one, when it is known.
func (f Finding) paramsKey() string {
	p := strings.TrimSpace(f.Params)
	if f.Parameter != "" {
		p += "\x1f" + f.Parameter
	}
	return p
}

// dastCheckKey is the key of a DAST finding whose template is in a
// same-check family: the family, the method, the URL template (scheme,
// host, port and path, as the identity keys it) and the parameter names on
// the asset. Its locator is the rule (hashed), so two templates of the family at one
// place share the key and differ in the locator; two findings of one
// template there hold one identity, never a pair.
func dastCheckKey(f Finding) (Key, bool) {
	rule, family, u := strings.TrimSpace(f.Rule), strings.TrimSpace(f.Family), strings.TrimSpace(f.URL)
	if f.AssetID == "" || rule == "" || family == "" || u == "" {
		return Key{}, false
	}
	return Key{Kind: KindDASTCheck, Key: hashKey(KindDASTCheck, f.AssetID, family, strings.ToUpper(strings.TrimSpace(f.Method)), u, f.paramsKey()), Locator: CheckLocator(rule)}, true
}

// CheckLocator is the dast_check locator of a template: a short hash of its
// id (the locator column is bounded; only equality matters).
func CheckLocator(rule string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rule)))
	return hex.EncodeToString(sum[:8])
}

// Holder is a stored finding that holds a key.
type Holder struct {
	FindingID string
	Rule      string
	StartLine int
	EndLine   int
	CreatedAt time.Time
	// Kind is the identity kind and Locator the vuln_asset locator.
	Kind    string
	Locator string
}

// Link is a link that exists, or one to make.
type Link struct {
	PrimaryID, MemberID string
	Rule                string
	State               string
}

// Input is everything Plan needs for one batch.
type Input struct {
	// Batch are the findings whose keys were just (re)computed.
	Batch []Finding
	// Holders lists, per key, every live finding that holds it (batch
	// findings included).
	Holders map[string][]Holder
	// KeyKinds names the kind of each key in Holders.
	KeyKinds map[string]string
	// Existing are the links that touch any finding involved (all states).
	Existing []Link
	// Created is the creation time of every finding involved.
	Created map[string]time.Time
}

// Plan is the links to make and the active links to release.
type Plan struct {
	Make    []Link
	Release []Link
	// Crowded counts keys skipped for having more than MaxHolders holders.
	Crowded int
}

func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "|" + b
}

func overlaps(aStart, aEnd, bStart, bEnd int) bool {
	if aEnd < aStart {
		aEnd = aStart
	}
	if bEnd < bStart {
		bEnd = bStart
	}
	return aStart <= bEnd && bStart <= aEnd
}

type edge struct {
	a, b string
	rule string
}

// PlanLinks decides the links of a batch:
//
//   - sast_overlap: two SAST findings sharing a key (same asset, path and CWE)
//     with different rules and overlapping line ranges;
//   - secret_value: two secret findings sharing the keyed hash of the value;
//   - vuln_asset: the same CVE on the same asset through another technique;
//   - dast_scheme: the same DAST check at the same page over http and https;
//   - dast_same_check: two templates of one same-check family at one place.
//
// A group is a star: a finding joins the group of the finding it matches
// (the existing primary stays), or two ungrouped findings form one with the
// earlier-created as primary. Two different groups are not fused. A pair a
// person unlinked is never linked again. Active links of a batch finding whose
// signal no longer holds are released.
func PlanLinks(in Input) Plan {
	var p Plan
	batch := make(map[string]bool, len(in.Batch))
	for _, f := range in.Batch {
		batch[f.ID] = true
	}
	g := newGroups(in)
	holds, edges, crowded := edgesOf(in, batch)
	p.Crowded = crowded
	p.Release = g.release(in.Existing, batch, holds)
	for _, e := range edges {
		if l, ok := g.place(e); ok {
			p.Make = append(p.Make, l)
		}
	}
	return p
}

// groups is the planner's view of the existing groups, updated as links
// are planned.
type groups struct {
	unlinked   map[string]bool
	groupOf    map[string]string // member -> primary (active)
	members    map[string]int    // primary -> active member count
	activeRule map[string]string // pair -> rule of an active link
	created    map[string]time.Time
}

func newGroups(in Input) *groups {
	g := &groups{unlinked: map[string]bool{}, groupOf: map[string]string{}, members: map[string]int{},
		activeRule: map[string]string{}, created: in.Created}
	for _, l := range in.Existing {
		switch l.State {
		case StateUnlinked:
			g.unlinked[pairKey(l.PrimaryID, l.MemberID)] = true
		case StateActive:
			g.groupOf[l.MemberID] = l.PrimaryID
			g.members[l.PrimaryID]++
			g.activeRule[pairKey(l.PrimaryID, l.MemberID)] = l.Rule
		}
	}
	return g
}

// edgesOf returns the pairs a rule joins now (pair -> rule, and in key
// order), only pairs with a batch finding, and the number of keys skipped
// for having too many holders.
func edgesOf(in Input, batch map[string]bool) (map[string]string, []edge, int) {
	holds := map[string]string{}
	var edges []edge
	crowded := 0
	keys := make([]string, 0, len(in.Holders))
	for k := range in.Holders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		hs := in.Holders[k]
		if len(hs) > MaxHolders {
			crowded++
			continue
		}
		for i := range hs {
			for j := range hs {
				a, b := hs[i], hs[j]
				if a.FindingID >= b.FindingID || (!batch[a.FindingID] && !batch[b.FindingID]) {
					continue
				}
				rule := ruleOf(in.KeyKinds[k], a, b)
				pk := pairKey(a.FindingID, b.FindingID)
				if _, dup := holds[pk]; rule == "" || dup {
					continue
				}
				holds[pk] = rule
				edges = append(edges, edge{a: a.FindingID, b: b.FindingID, rule: rule})
			}
		}
	}
	return holds, edges, crowded
}

// ruleOf is the rule two holders of one key satisfy, "" for none.
func ruleOf(kind string, a, b Holder) string {
	switch kind {
	case KindSASTCWE:
		if strings.TrimSpace(a.Rule) != strings.TrimSpace(b.Rule) && overlaps(a.StartLine, a.EndLine, b.StartLine, b.EndLine) {
			return RuleSASTOverlap
		}
	case KindSecretValue:
		return RuleSecretValue
	case KindVulnAsset:
		// The same CVE on the same asset through different techniques, or
		// at a host-level and a port-level location. Same technique at the
		// same place is one component or one scanner's second report, not a
		// second view of the issue.
		if LocatorsAgree(a.Locator, b.Locator) && (a.Kind != b.Kind || a.Locator != b.Locator) {
			return RuleVulnAsset
		}
	case KindDASTPoint:
		// The same check at the same page over http and over https. Each
		// scheme is its own finding (another origin, port and transport);
		// two holders with the same scheme hold one identity, never a pair.
		if a.Locator != "" && b.Locator != "" && a.Locator != b.Locator {
			return RuleDASTScheme
		}
	case KindDASTCheck:
		// Two templates of one family at the same place.
		if a.Locator != "" && b.Locator != "" && a.Locator != b.Locator {
			return RuleDASTSameCheck
		}
	}
	return ""
}

// LocatorsAgree reports whether two vuln_asset locators can be the same
// place: equal, or one is the whole host. Both must be set.
func LocatorsAgree(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || a == HostLocator || b == HostLocator
}

// VulnSignal derives, from the fields of a network, dast or sca identity key,
// the canonical CVE and the locator of the finding. The CVE is the key's own
// id (network and sca: "vuln"; dast: the rule, which is the CVE for a CVE
// template); "" when it is not a CVE. The locator is the network port, the
// DAST URL's effective port (the scheme's default when the URL has none), or
// HostLocator.
func VulnSignal(kind, vuln, rule, port, tmplURL string) (cve, locator string) {
	switch kind {
	case "network":
		cve, locator = vuln, strings.TrimSpace(port)
	case "sca":
		cve, locator = vuln, HostLocator
	case "dast":
		cve = rule
		locator = urlLocator(tmplURL)
	default:
		return "", ""
	}
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if !cveID.MatchString(cve) || locator == "" {
		return "", ""
	}
	return cve, locator
}

// urlLocator is "port/tcp" of an http(s) URL template, "" when it has none.
func urlLocator(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return ""
		}
	}
	return port + "/tcp"
}

// release returns the active links of batch findings (as member, or as the
// primary of a member in the batch) whose rule no longer holds. vuln_alias
// links are decided at re-key, not here.
func (g *groups) release(existing []Link, batch map[string]bool, holds map[string]string) []Link {
	out := make([]Link, 0, len(existing))
	for _, l := range existing {
		if l.State != StateActive || l.Rule == RuleVulnAlias || (!batch[l.MemberID] && !batch[l.PrimaryID]) {
			continue
		}
		if holds[pairKey(l.PrimaryID, l.MemberID)] == l.Rule {
			continue
		}
		out = append(out, l)
		delete(g.groupOf, l.MemberID)
		delete(g.activeRule, pairKey(l.PrimaryID, l.MemberID))
		g.members[l.PrimaryID]--
	}
	return out
}

func (g *groups) earlier(a, b string) bool {
	ca, cb := g.created[a], g.created[b]
	if !ca.Equal(cb) {
		return ca.Before(cb)
	}
	return a < b
}

// group is the primary of id's group, "" for none.
func (g *groups) group(id string) string {
	if p, ok := g.groupOf[id]; ok {
		return p
	}
	if g.members[id] > 0 {
		return id
	}
	return ""
}

// place decides the link an edge makes: a finding joins the group of the
// finding it matches, or two ungrouped findings form one with the earlier
// as primary. Two grouped findings make nothing.
//
// A secret value is one credential, so matching any member is matching the
// group. A SAST overlap is not transitive (40-45 overlaps 42 and 44-50, which
// do not overlap each other): a finding joins a SAST group only by matching
// its primary, so a wide line range can never chain separate issues into one
// group (counted once), and every member's link still holds when it is
// derived again (no release and re-link on each sighting).
func (g *groups) place(e edge) (Link, bool) {
	if g.unlinked[pairKey(e.a, e.b)] {
		return Link{}, false
	}
	ga, gb := g.group(e.a), g.group(e.b)
	switch {
	case ga == "" && gb == "":
		if g.earlier(e.a, e.b) {
			return g.join(e.a, e.b, e.rule)
		}
		return g.join(e.b, e.a, e.rule)
	case ga != "" && gb == "":
		if e.rule == RuleSASTOverlap && ga != e.a {
			return Link{}, false
		}
		return g.join(ga, e.b, e.rule)
	case ga == "" && gb != "":
		if e.rule == RuleSASTOverlap && gb != e.b {
			return Link{}, false
		}
		return g.join(gb, e.a, e.rule)
	}
	return Link{}, false
}

func (g *groups) join(primary, member, rule string) (Link, bool) {
	pk := pairKey(primary, member)
	if primary == member || g.unlinked[pk] || g.members[primary] >= MaxMembers {
		return Link{}, false
	}
	if _, ok := g.activeRule[pk]; ok {
		return Link{}, false
	}
	g.groupOf[member] = primary
	g.members[primary]++
	g.activeRule[pk] = rule
	return Link{PrimaryID: primary, MemberID: member, Rule: rule, State: StateActive}, true
}

// GroupMember is one finding of a same-issue group, as the group view shows
// it. Never a key or a secret value.
type GroupMember struct {
	FindingID  string
	AssetID    string
	AssetName  string
	AssignedTo string
	Title      string
	ToolName   string
	RuleID     string
	Status     string
	Severity   string
	FilePath   string
	StartLine  int
	CreatedAt  time.Time
	IsPrimary  bool
	// Rule and Basis of the member's link (empty for the primary).
	Rule     string
	Basis    []string
	LinkedAt *time.Time
}
