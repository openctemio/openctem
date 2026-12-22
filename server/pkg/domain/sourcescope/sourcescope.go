// Package sourcescope is what a scanner the organization runs is set to scan:
// the scan definitions of a connector's source, and the asset lists,
// repositories and scan zones they use
// (docs/architecture/tenable-sc-connector.md, "Configured scope").
//
// It describes the source's configuration. It is never an authorization to
// scan and never proof that an address was scanned. It arrives from a
// connector in numbered parts and is untrusted: every value is checked and
// capped here, and what cannot be read makes its object incomplete, so what
// is absent from it is unknown, never removed.
package sourcescope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Version is the wire version this package reads.
const Version = 1

// Kinds of an object.
const (
	KindScan       = "scan"
	KindAssetList  = "asset_list"
	KindRepository = "repository"
	KindZone       = "scan_zone"
)

// Kinds are the kinds, in display order.
var Kinds = []string{KindScan, KindAssetList, KindRepository, KindZone}

// Reasons a kind was not read completely.
const (
	GapForbidden   = "forbidden"
	GapFailed      = "failed"
	GapUnsupported = "unsupported"
	GapTruncated   = "truncated"
)

var gapReasons = []string{GapForbidden, GapFailed, GapUnsupported, GapTruncated}

// Limits.
const (
	MaxParts          = 1000
	MaxPartBytes      = 64 << 10
	MaxObjects        = 20000
	MaxRanges         = 50000
	MaxNames          = 100000
	maxObjectsPerPart = 2000
	maxEntriesPerPart = 5000
	maxRefs           = 1000
	maxIDLen          = 64
	maxNameLen        = 255
	maxDefinitionLen  = 4096
	maxHostNameLen    = 253
)

// ErrInvalid: a part is not a readable scope.
var ErrInvalid = errors.New("the reported scope is not readable")

// ErrIncomplete: not every part of the scope arrived.
var ErrIncomplete = errors.New("part of the reported scope did not arrive")

// Object is one configured object of the source.
type Object struct {
	Kind string `json:"kind"`
	// SourceID is its id in the source, unique within the kind.
	SourceID string `json:"id"`
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"`
	// Ranges (an address, a CIDR block or "first-last") and Names (DNS
	// names), as the source spells them, canonical.
	Ranges       []string `json:"ranges,omitempty"`
	Names        []string `json:"names,omitempty"`
	Definition   string   `json:"definition,omitempty"`
	AssetListIDs []string `json:"asset_list_ids,omitempty"`
	PolicyID     string   `json:"policy_id,omitempty"`
	RepositoryID string   `json:"repository_id,omitempty"`
	ZoneID       string   `json:"zone_id,omitempty"`
	Schedule     string   `json:"schedule,omitempty"`
	LastRunAt    string   `json:"last_run_at,omitempty"`
	// Incomplete: entries are missing; an absent one is unknown, not gone.
	Incomplete bool `json:"incomplete,omitempty"`
}

// Key names the object within its source.
func (o Object) Key() string { return o.Kind + ":" + o.SourceID }

// Gap is a kind the connector could not read completely.
type Gap struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Count  int    `json:"count,omitempty"`
}

// Part is one part of a reported scope.
type Part struct {
	V       int      `json:"v"`
	Part    int      `json:"part"`
	Parts   int      `json:"parts"`
	Objects []Object `json:"objects,omitempty"`
	Gaps    []Gap    `json:"gaps,omitempty"`
}

// Scope is a whole reported scope.
type Scope struct {
	Objects []Object
	Gaps    []Gap
}

// Stored is an object as the platform keeps it.
type Stored struct {
	Object
	ID            string
	IntegrationID string
	FirstSeenAt   time.Time
	LastSeenAt    time.Time
	// GoneAt: when a complete read no longer listed it (nil: listed).
	GoneAt *time.Time
	// RangeCount and NameCount are the entries it holds; a list read may
	// carry fewer in Ranges and Names.
	RangeCount, NameCount int
}

// CompleteKind reports whether every object of a kind was read, so that one
// that is absent is really gone from the source.
func (s Scope) CompleteKind(kind string) bool {
	return !slices.ContainsFunc(s.Gaps, func(g Gap) bool { return g.Kind == kind })
}

var (
	idRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
	hostRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)
)

// ParsePart reads one part from a report's extension value. A part whose
// frame cannot be read is refused; an object's unreadable entry is left out
// and makes the object incomplete.
func ParsePart(value any) (Part, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > MaxPartBytes {
		return Part{}, fmt.Errorf("%w: too large", ErrInvalid)
	}
	var p Part
	if err := json.Unmarshal(raw, &p); err != nil {
		return Part{}, fmt.Errorf("%w: %s", ErrInvalid, "unexpected shape")
	}
	switch {
	case p.V != Version:
		return Part{}, fmt.Errorf("%w: version %d", ErrInvalid, p.V)
	case p.Parts < 1 || p.Parts > MaxParts || p.Part < 1 || p.Part > p.Parts:
		return Part{}, fmt.Errorf("%w: part %d of %d", ErrInvalid, p.Part, p.Parts)
	case len(p.Objects) > maxObjectsPerPart:
		return Part{}, fmt.Errorf("%w: %d objects in one part", ErrInvalid, len(p.Objects))
	case len(p.Gaps) > len(Kinds)*len(gapReasons):
		return Part{}, fmt.Errorf("%w: %d gaps", ErrInvalid, len(p.Gaps))
	}
	for i := range p.Objects {
		if err := p.Objects[i].normalize(); err != nil {
			return Part{}, err
		}
	}
	for _, g := range p.Gaps {
		if !slices.Contains(Kinds, g.Kind) || !slices.Contains(gapReasons, g.Reason) || g.Count < 0 {
			return Part{}, fmt.Errorf("%w: unknown gap", ErrInvalid)
		}
	}
	return p, nil
}

func (o *Object) normalize() error {
	if !slices.Contains(Kinds, o.Kind) || !validID(o.SourceID) {
		return fmt.Errorf("%w: an object without a known kind and id", ErrInvalid)
	}
	if len(o.Ranges)+len(o.Names) > maxEntriesPerPart || len(o.AssetListIDs) > maxRefs {
		return fmt.Errorf("%w: too many entries in one object", ErrInvalid)
	}
	o.Name, o.Type = text(o.Name, maxNameLen), text(o.Type, maxIDLen)
	o.Definition, o.Schedule = text(o.Definition, maxDefinitionLen), text(o.Schedule, maxNameLen)
	if _, err := time.Parse(time.RFC3339, o.LastRunAt); err != nil {
		o.LastRunAt = ""
	}
	for _, ref := range []*string{&o.PolicyID, &o.RepositoryID, &o.ZoneID} {
		if *ref != "" && !validID(*ref) {
			*ref = ""
		}
	}
	keep := func(in []string, canon func(string) (string, bool)) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			if c, ok := canon(v); ok {
				out = append(out, c)
			} else {
				o.Incomplete = true
			}
		}
		return out
	}
	o.Ranges = keep(o.Ranges, func(s string) (string, bool) {
		r, err := ParseRange(s)
		return r.String(), err == nil
	})
	o.Names = keep(o.Names, func(s string) (string, bool) {
		s = strings.ToLower(s)
		return s, len(s) <= maxHostNameLen && hostRE.MatchString(s)
	})
	o.AssetListIDs = keep(o.AssetListIDs, func(s string) (string, bool) { return s, validID(s) })
	return nil
}

func validID(s string) bool { return len(s) <= maxIDLen && idRE.MatchString(s) }

// text keeps at most n characters of printable text.
func text(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if utf8.RuneCountInString(s) <= n {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(string([]rune(s)[:n]))
}

// Assemble joins the parts of one scope. It fails unless every part is
// there exactly once, and never returns a partial scope.
func Assemble(parts []Part) (Scope, error) {
	if len(parts) == 0 {
		return Scope{}, fmt.Errorf("%w: none did", ErrIncomplete)
	}
	total := parts[0].Parts
	byNumber := make(map[int]Part, len(parts))
	for _, p := range parts {
		if p.Parts != total {
			return Scope{}, fmt.Errorf("%w: parts of two scopes", ErrInvalid)
		}
		byNumber[p.Part] = p
	}
	if len(byNumber) != total {
		return Scope{}, fmt.Errorf("%w: %d of %d did", ErrIncomplete, len(byNumber), total)
	}
	var out Scope
	index := map[string]int{}
	ranges, names := 0, 0
	for n := 1; n <= total; n++ {
		p := byNumber[n]
		for _, g := range p.Gaps {
			if !slices.Contains(out.Gaps, g) {
				out.Gaps = append(out.Gaps, g)
			}
		}
		for _, o := range p.Objects {
			ranges += len(o.Ranges)
			names += len(o.Names)
			if ranges > MaxRanges || names > MaxNames || len(out.Objects) >= MaxObjects {
				return Scope{}, fmt.Errorf("%w: larger than the platform keeps", ErrInvalid)
			}
			i, seen := index[o.Key()]
			if !seen {
				index[o.Key()] = len(out.Objects)
				out.Objects = append(out.Objects, o)
				continue
			}
			// A continued object: its further entries.
			prev := &out.Objects[i]
			prev.Ranges = append(prev.Ranges, o.Ranges...)
			prev.Names = append(prev.Names, o.Names...)
			prev.Incomplete = prev.Incomplete || o.Incomplete
		}
	}
	for i := range out.Objects {
		out.Objects[i].Ranges = unique(out.Objects[i].Ranges)
		out.Objects[i].Names = unique(out.Objects[i].Names)
	}
	return out, nil
}

// MergeKnown returns next with the entries of prev it does not list, when
// next is incomplete: a read that missed entries never erases them.
func MergeKnown(prev, next Object) Object {
	if !next.Incomplete {
		return next
	}
	next.Ranges = capped(unique(append(slices.Clone(next.Ranges), prev.Ranges...)), MaxRanges)
	next.Names = capped(unique(append(slices.Clone(next.Names), prev.Names...)), MaxNames)
	return next
}

func capped(in []string, n int) []string { return in[:min(len(in), n)] }

func unique(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// Range is an inclusive address range.
type Range struct{ First, Last netip.Addr }

// String is the canonical spelling: the address, the CIDR block when the
// range is one, else "first-last".
func (r Range) String() string {
	if !r.First.IsValid() {
		return ""
	}
	if r.First == r.Last {
		return r.First.String()
	}
	if p := r.Prefixes(); len(p) == 1 {
		return p[0].String()
	}
	return r.First.String() + "-" + r.Last.String()
}

// ParseRange reads an address, a CIDR block or a "first-last" range.
func ParseRange(s string) (Range, error) {
	bad := fmt.Errorf("%w: not an address range", ErrInvalid)
	if a, b, ok := strings.Cut(s, "-"); ok {
		first, err1 := netip.ParseAddr(a)
		last, err2 := netip.ParseAddr(b)
		if err1 != nil || err2 != nil || first.Zone() != "" || last.Zone() != "" {
			return Range{}, bad
		}
		first, last = first.Unmap(), last.Unmap()
		if first.Is4() != last.Is4() || last.Less(first) {
			return Range{}, bad
		}
		return Range{first, last}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return Range{}, bad
		}
		return Range{a.Unmap(), a.Unmap()}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return Range{}, bad
	}
	p = p.Masked()
	return Range{p.Addr(), lastOf(p)}, nil
}

func lastOf(p netip.Prefix) netip.Addr {
	raw := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	a, _ := netip.AddrFromSlice(raw)
	return a
}

// Prefixes is the smallest set of CIDR blocks that holds exactly the range
// (at most 62 for IPv4, 254 for IPv6). It never lists addresses.
func (r Range) Prefixes() []netip.Prefix {
	var out []netip.Prefix
	first := r.First
	for first.IsValid() && !r.Last.Less(first) {
		// The widest block that starts at first and ends within the range.
		bits := first.BitLen()
		for bits > 0 {
			p := netip.PrefixFrom(first, bits-1)
			if p.Masked().Addr() != first || r.Last.Less(lastOf(p)) {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(first, bits)
		out = append(out, p)
		first = lastOf(p).Next()
	}
	return out
}

// Change is what applying a pull did.
type Change struct {
	Added, Updated, Returned, Gone int
}

// Any reports whether the pull changed anything.
func (c Change) Any() bool { return c.Added+c.Updated+c.Returned+c.Gone > 0 }

// SameEntries reports whether two reads of an object hold the same entries
// (in any order).
func SameEntries(a, b Object) bool { return sameSet(a.Ranges, b.Ranges) && sameSet(a.Names, b.Names) }

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	have := make(map[string]struct{}, len(a))
	for _, v := range a {
		have[v] = struct{}{}
	}
	for _, v := range b {
		if _, ok := have[v]; !ok {
			return false
		}
	}
	return true
}

// Filter narrows a list of stored objects.
type Filter struct {
	Kind, Search  string
	Limit, Offset int
}
