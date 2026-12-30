// Package runlog is a task's run log: what a scan task sent to each host
// (requests, connections, first and last request, response classes) and
// which checks it ran, as its sensor reports it in the result metadata
// member "run_log" (docs/architecture/scan-run-log.md). It answers "was
// this traffic ours?" when a target's owner asks about requests they saw.
//
// Everything here is sensor-supplied: parsed defensively, bounded, cleaned
// and only ever shown as text. The address the traffic left from is never
// taken from the sensor: the platform records the address it saw the sensor
// at, or the verified exit addresses of the proxy endpoints it handed the
// job (see Via and the server's run log service).
package runlog

import (
	"encoding/json"
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// MetaKey is the result metadata member a run log travels in.
const MetaKey = "run_log"

// Version is the wire format version this package reads.
const Version = 1

// Bounds of what a task's run log keeps.
const (
	// MaxHosts bounds the host rows of one task; HostsTotal counts all.
	MaxHosts = 2000
	// MaxChecks bounds the check ids of one task; ChecksTotal counts all.
	MaxChecks = 5000
	// MaxAddrs bounds the addresses of one host.
	MaxAddrs = 16
	// MaxEndpoints bounds the proxy endpoint ids of one task.
	MaxEndpoints = 64
	// MaxCount clamps every count.
	MaxCount = 1_000_000_000
	// TimeSlack is how far outside the task's own window a reported time
	// may be before it is clamped to the window.
	TimeSlack = 5 * time.Minute

	maxHostRunes    = 256
	maxCheckRunes   = 128
	maxToolRunes    = 64
	maxVersionRunes = 64
	// maxRawBytes bounds the member a parse reads.
	maxRawBytes = 2 << 20
)

// How a task's traffic left the sensor.
const (
	// ViaDirect: from the sensor host's own address.
	ViaDirect = "direct"
	// ViaProxy: through the organization's proxy pool.
	ViaProxy = "proxy"
	// ViaShared: a shared (platform) sensor ran it; its address is the
	// platform's published egress, not stored per task.
	ViaShared = "shared"
	// ViaUnknown: the sensor did not say.
	ViaUnknown = "unknown"
)

// Status classes a host's responses are counted in.
type Status struct {
	S2xx  int64 `json:"2xx"`
	S3xx  int64 `json:"3xx"`
	S4xx  int64 `json:"4xx"`
	S5xx  int64 `json:"5xx"`
	Error int64 `json:"error"`
}

// Host is what one task sent to one host.
type Host struct {
	Host        string       `json:"host"`
	Addrs       []netip.Addr `json:"addrs"`
	Requests    int64        `json:"requests"`
	Connections int64        `json:"connections"`
	FirstAt     time.Time    `json:"first_at"`
	LastAt      time.Time    `json:"last_at"`
	Status      Status       `json:"status"`
	ChecksTotal int          `json:"checks_total"`
	// OutsideTargets: the host is none of the task's targets (nor a name
	// under a domain target, nor an address in a range target). It is kept
	// and shown, never dropped (a tool followed a redirect, a crawler left
	// the start host); the console marks it.
	OutsideTargets bool `json:"outside_targets"`
	// timed: the sensor gave this row's times (not the window's edges).
	timed bool
}

// Log is a task's run log as the sensor reported it, bounded and cleaned.
type Log struct {
	Tool        string
	ToolVersion string
	// Via is how the traffic left: ViaDirect, ViaProxy or ViaUnknown (the
	// service sets ViaShared for a shared sensor whatever it says).
	Via string
	// Endpoints are the proxy endpoint ids the sensor says carried the
	// traffic (the service keeps only those the platform handed the job).
	Endpoints   []uuid.UUID
	Checks      []string
	ChecksTotal int
	// ChecksNotSent counts the checks that could not leave the sensor.
	ChecksNotSent int
	Hosts         []Host
	HostsTotal    int
}

// Window is the task's own time window (claim or start to completion):
// reported times outside it, past TimeSlack, are clamped to it, and a host
// without times takes it.
type Window struct {
	From, To time.Time
}

func clampCount(v any) int64 {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || f <= 0 {
		return 0
	}
	if f >= MaxCount {
		return MaxCount
	}
	return int64(f)
}

// Parse reads a result's run_log member. A member that is missing, not an
// object, of another version or oversized yields ok=false: the task then
// has no run log (an older sensor), never an error. targets are the task's
// targets (command payload), used to mark hosts outside them.
func Parse(raw json.RawMessage, targets []string, w Window) (Log, bool) {
	if len(raw) == 0 || len(raw) > maxRawBytes {
		return Log{}, false
	}
	var in struct {
		V           int               `json:"v"`
		Tool        string            `json:"tool"`
		ToolVersion string            `json:"tool_version"`
		Egress      map[string]any    `json:"egress"`
		Checks      []any             `json:"checks"`
		ChecksTotal any               `json:"checks_total"`
		NotRun      json.RawMessage   `json:"checks_not_run"`
		Hosts       []json.RawMessage `json:"hosts"`
		HostsTotal  any               `json:"hosts_total"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || in.V != Version {
		return Log{}, false
	}
	l := Log{
		Tool:        safetext.SingleLine(in.Tool, maxToolRunes),
		ToolVersion: safetext.SingleLine(in.ToolVersion, maxVersionRunes),
		Via:         ViaUnknown,
	}
	if via, _ := in.Egress["via"].(string); via == ViaDirect || via == ViaProxy {
		l.Via = via
	}
	if eps, ok := in.Egress["endpoints"].([]any); ok {
		l.Endpoints = parseEndpoints(eps)
	}
	l.Checks = parseChecks(in.Checks)
	l.ChecksTotal = int(max(clampCount(in.ChecksTotal), int64(len(l.Checks))))
	l.ChecksNotSent = countNotSent(in.NotRun)
	l.Hosts = parseHosts(in.Hosts, newTargetSet(targets), w, l.ChecksTotal)
	l.HostsTotal = int(max(clampCount(in.HostsTotal), int64(len(in.Hosts)), int64(len(l.Hosts))))
	return l, true
}

// countNotSent counts the entries of checks_not_run without a host: the
// checks that could not be sent (the others got no answer from some hosts).
func countNotSent(raw json.RawMessage) int {
	var in []struct {
		Check string            `json:"check"`
		Hosts []json.RawMessage `json:"hosts"`
	}
	if json.Unmarshal(raw, &in) != nil {
		return 0
	}
	seen := map[string]bool{}
	for _, n := range in {
		if len(n.Hosts) == 0 && checkID(n.Check) && len(seen) < MaxChecks {
			seen[n.Check] = true
		}
	}
	return len(seen)
}

func parseEndpoints(in []any) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	for _, v := range in {
		s, _ := v.(string)
		id, err := uuid.Parse(strings.TrimSpace(s))
		if err != nil || seen[id] || id == uuid.Nil {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) == MaxEndpoints {
			break
		}
	}
	return out
}

// checkID reports whether s is a check id we keep: letters, digits and
// . _ : / - only (a template id, a rule id, a probe name).
func checkID(s string) bool {
	if s == "" || len([]rune(s)) > maxCheckRunes {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == ':', r == '/', r == '-':
		default:
			return false
		}
	}
	return true
}

// parseChecks keeps the valid check ids, de-duplicated and sorted, at most
// MaxChecks.
func parseChecks(in []any) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		s, _ := v.(string)
		s = strings.TrimSpace(s)
		if !checkID(s) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > MaxChecks {
		out = out[:MaxChecks]
	}
	return out
}

// NormalizeHost is the form a host is stored and looked up under: lower
// case, no trailing dot, no brackets, no port or scheme (a URL or host:port
// is cut to its host). "" when nothing usable is left.
func NormalizeHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	} else if a, err := netip.ParseAddrPort(s); err == nil {
		s = a.Addr().String()
	} else if h, _, ok := strings.Cut(s, ":"); ok && !strings.Contains(s[len(h)+1:], ":") {
		s = h // name:port
	}
	s = strings.TrimSuffix(strings.ToLower(strings.Trim(s, "[]")), ".")
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if s == "" || !hostChars(s) {
		return ""
	}
	return safetext.SingleLine(s, maxHostRunes)
}

// hostChars reports whether s has only the characters of a host name:
// ASCII letters and digits, '.', '-', '_', and non-ASCII letters (an
// internationalized name as the tool printed it).
func hostChars(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		case r > 0x7f && unicode.IsLetter(r):
		default:
			return false
		}
	}
	return true
}

func parseHosts(in []json.RawMessage, targets targetSet, w Window, checksTotal int) []Host {
	byHost := map[string]int{}
	out := []Host{}
	for _, raw := range in {
		if len(out) >= MaxHosts {
			break
		}
		var h struct {
			Host        string         `json:"host"`
			Addrs       []any          `json:"addrs"`
			Requests    any            `json:"requests"`
			Connections any            `json:"connections"`
			FirstAt     string         `json:"first_at"`
			LastAt      string         `json:"last_at"`
			Status      map[string]any `json:"status"`
			ChecksTotal any            `json:"checks_total"`
		}
		if json.Unmarshal(raw, &h) != nil {
			continue
		}
		name := NormalizeHost(h.Host)
		if name == "" {
			continue
		}
		row := Host{
			Host:        name,
			Addrs:       parseAddrs(h.Addrs, name),
			Requests:    clampCount(h.Requests),
			Connections: clampCount(h.Connections),
			Status: Status{
				S2xx: clampCount(h.Status["2xx"]), S3xx: clampCount(h.Status["3xx"]),
				S4xx: clampCount(h.Status["4xx"]), S5xx: clampCount(h.Status["5xx"]),
				Error: clampCount(h.Status["error"]),
			},
			ChecksTotal: int(clampCount(h.ChecksTotal)),
		}
		if row.ChecksTotal == 0 {
			row.ChecksTotal = checksTotal
		}
		row.FirstAt, row.LastAt, row.timed = times(h.FirstAt, h.LastAt, w)
		row.OutsideTargets = !targets.contains(name, row.Addrs)
		if i, ok := byHost[name]; ok {
			out[i] = merge(out[i], row)
			continue
		}
		byHost[name] = len(out)
		out = append(out, row)
	}
	return out
}

// merge adds a second row of the same host to the first.
func merge(a, b Host) Host {
	a.Requests = min(a.Requests+b.Requests, MaxCount)
	a.Connections = min(a.Connections+b.Connections, MaxCount)
	a.Status.S2xx = min(a.Status.S2xx+b.Status.S2xx, MaxCount)
	a.Status.S3xx = min(a.Status.S3xx+b.Status.S3xx, MaxCount)
	a.Status.S4xx = min(a.Status.S4xx+b.Status.S4xx, MaxCount)
	a.Status.S5xx = min(a.Status.S5xx+b.Status.S5xx, MaxCount)
	a.Status.Error = min(a.Status.Error+b.Status.Error, MaxCount)
	a.ChecksTotal = max(a.ChecksTotal, b.ChecksTotal)
	switch {
	case !b.timed:
		// A row without times does not widen a timed one.
	case !a.timed:
		a.FirstAt, a.LastAt, a.timed = b.FirstAt, b.LastAt, true
	default:
		if b.FirstAt.Before(a.FirstAt) {
			a.FirstAt = b.FirstAt
		}
		if b.LastAt.After(a.LastAt) {
			a.LastAt = b.LastAt
		}
	}
	a.Addrs = addAddrs(a.Addrs, b.Addrs)
	a.OutsideTargets = a.OutsideTargets && b.OutsideTargets
	return a
}

func addAddrs(a, b []netip.Addr) []netip.Addr {
	for _, x := range b {
		if len(a) >= MaxAddrs {
			break
		}
		dup := false
		for _, y := range a {
			if x == y {
				dup = true
				break
			}
		}
		if !dup {
			a = append(a, x)
		}
	}
	return a
}

// parseAddrs keeps the valid addresses (an address host is its own).
func parseAddrs(in []any, host string) []netip.Addr {
	out := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		out = append(out, a.Unmap())
	}
	var more []netip.Addr
	for _, v := range in {
		s, _ := v.(string)
		if a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]")); err == nil && a.Zone() == "" {
			more = append(more, a.Unmap())
		}
	}
	return addAddrs(out, more)
}

// times reads a host's first and last request times, clamped to the task's
// window (with TimeSlack); a missing or unreadable time takes the window's
// edge. timed reports whether either time was the sensor's own.
func times(first, last string, w Window) (f, l time.Time, timed bool) {
	lo, hi := w.From.Add(-TimeSlack), w.To.Add(TimeSlack)
	read := func(s string, def time.Time) time.Time {
		t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
		if err != nil || t.Before(lo) || t.After(hi) {
			return def
		}
		timed = true
		return t.UTC()
	}
	f, l = read(first, w.From), read(last, w.To)
	if l.Before(f) {
		f, l = l, f
	}
	return f, l, timed
}

// targetSet is a task's targets in the forms a host is matched against.
type targetSet struct {
	names    map[string]bool
	prefixes []netip.Prefix
	any      bool
}

func newTargetSet(targets []string) targetSet {
	s := targetSet{names: map[string]bool{}}
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if p, err := netip.ParsePrefix(t); err == nil {
			s.prefixes = append(s.prefixes, p.Masked())
			s.any = true
			continue
		}
		if n := NormalizeHost(t); n != "" {
			s.names[strings.TrimPrefix(n, "*.")] = true
			s.any = true
		}
	}
	return s
}

// contains reports whether host (or one of its addresses) is one of the
// targets, a name under a domain target, or an address in a range target.
// A task whose targets could not be read contains every host (nothing to
// tell apart, so nothing is marked).
func (s targetSet) contains(host string, addrs []netip.Addr) bool {
	if !s.any {
		return true
	}
	if s.names[host] {
		return true
	}
	for n := range s.names {
		if strings.HasSuffix(host, "."+n) {
			return true
		}
	}
	for _, a := range addrs {
		if s.names[a.String()] {
			return true
		}
		for _, p := range s.prefixes {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}
