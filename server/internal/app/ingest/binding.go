package ingest

// Result binding (docs/rfcs/RFC-040-platform-sensor-mutual-distrust.md §5.3,
// owner decision Q6 (a)): which existing objects a sensor report may change.
//
// A report is bound when it names a command assigned to the submitting sensor
// and still open; it may then change the existing assets the command's
// targets cover, and reopen findings a person resolved on them. Anything else
// a sensor sends is unsolicited: it may create assets and findings and update
// open findings, but it never changes an existing asset (flags, exposure,
// classification, ownership, status, name) and never reopens a finding a
// person resolved.

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// BindingKind is where a report's authority comes from.
type BindingKind int

const (
	// BindingUnsolicited: a sensor report that names no command (the zero
	// value, so a caller that says nothing gets the limited behavior).
	BindingUnsolicited BindingKind = iota
	// BindingCommand: a report for a command assigned to the submitting
	// sensor and open when the report arrived.
	BindingCommand
	// BindingTrusted: not a sensor report: a tenant upload, a platform
	// import, or a quarantined report a person accepted.
	BindingTrusted
	// BindingCIRun: a report uploaded with a CI run's token (RFC-051). The
	// run was admitted by the tenant's trust configuration for exactly one
	// repository; the report may change that repository asset and nothing
	// else, and never resolves findings on a source's say-so.
	BindingCIRun
	// BindingEdge: a report an edge sensor wrote outside the network, in a
	// page the platform opened and verified itself (RFC-159). Evidence,
	// never authority: like an unsolicited report it creates assets and
	// findings and updates open findings, but never changes an existing
	// asset, never reopens a finding a person resolved, never resolves
	// anything, and never moves another source's sighting (scan id, sensor).
	BindingEdge
	// BindingLate: a report of a run that lost its lease, sent late by the
	// sensor that held it (v2_late.go, late_apply.go). Observations, never
	// authority: its items are kept only inside the old run's targets and
	// tool (the rest is held for review); like an edge report it creates
	// assets and findings and updates open findings, but never changes an
	// existing asset, never reopens a finding a person resolved, never
	// resolves anything and never moves a finding's scan identity. It names
	// no command, so it never settles the run that replaced the lost one.
	BindingLate
)

// Binding is the authority behind a report.
type Binding struct {
	Kind BindingKind
	// CommandID is the bound command (BindingCommand only).
	CommandID *shared.ID
	// Targets are the bound command's targets: the scope inside which the
	// report may change existing assets.
	Targets []string
	// Tool is the bound command's tool ("" when it names none); a bound
	// report must be from that tool.
	Tool string
	// CommandType is the bound command's type (BindingCommand only).
	CommandType command.CommandType
	// Capability is the capability the bound command runs ("" when its
	// payload names none). The platform sets the source of the report's web
	// endpoints from it (webendpoint.BindSource), never from the report.
	Capability string
	// StepCapability is the capability the bound command serves when its
	// tool runs it as another one ("" otherwise): what the report answers.
	StepCapability string
	// StepRunID is the workflow step run the bound command belongs to (nil
	// for a command outside a scan run): the scan run its results came from.
	StepRunID *shared.ID
	// ScanZoneID is the scan zone the bound command was routed to (nil:
	// none): the vantage point of the sensor's DNS answers.
	ScanZoneID *shared.ID
	// CIRunID is the CI run the report belongs to (BindingCIRun only).
	CIRunID *shared.ID
	// DispatchedAt is when the bound command was handed to the sensor
	// (BindingCommand), or when the CI run started (BindingCIRun): the
	// report cannot have observed anything earlier, so its timestamp is
	// clamped up to it.
	DispatchedAt time.Time
	// JobPorts and JobTopPorts are the bound command's port settings
	// (BindingCommand only): what a port scan covered.
	JobPorts, JobTopPorts string
	// LateCommandID and LateLeaseEpoch are the run a late report was made
	// for (BindingLate only): provenance, never a binding to the command.
	LateCommandID  *shared.ID
	LateLeaseEpoch int
}

// Run is the scan task or CI run the report belongs to ("" for none).
func (b Binding) Run() string {
	switch {
	case b.CommandID != nil:
		return b.CommandID.String()
	case b.CIRunID != nil:
		return b.CIRunID.String()
	}
	return ""
}

// CommandBinding binds a report to cmd, which the caller has checked is
// assigned to the submitting sensor and open.
func CommandBinding(cmd *command.Command) Binding {
	id := cmd.ID
	dispatched := cmd.CreatedAt
	if cmd.AcknowledgedAt != nil {
		dispatched = *cmd.AcknowledgedAt
	}
	ports, top := command.PayloadPortSettings(cmd.Payload)
	return Binding{Kind: BindingCommand, CommandID: &id, Targets: CommandTargets(cmd), Tool: commandTool(cmd),
		CommandType: cmd.Type, Capability: command.PayloadCapability(cmd.Payload), StepRunID: cmd.StepRunID, ScanZoneID: cmd.ScanZoneID,
		StepCapability: command.PayloadStepCapability(cmd.Payload), DispatchedAt: dispatched, JobPorts: ports, JobTopPorts: top}
}

// TrustedBinding is the binding of a server-side ingest.
func TrustedBinding() Binding { return Binding{Kind: BindingTrusted} }

// EdgeBinding is the binding of an edge page's report (RFC-159).
func EdgeBinding() Binding { return Binding{Kind: BindingEdge} }

// EdgeToolPrefix starts the tool name of every edge report ("edge:" and the
// page's source adapter id). It is reserved: a report of any other binding
// that names such a tool is refused, so the label cannot be borrowed.
const EdgeToolPrefix = "edge:"

// hasEdgeToolPrefix reports whether a tool name is an edge report's.
func hasEdgeToolPrefix(tool string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(tool)), EdgeToolPrefix)
}

// CIRunBinding binds a report to a CI run on one repository (RFC-051).
func CIRunBinding(runID shared.ID, repository string) Binding {
	id := runID
	return Binding{Kind: BindingCIRun, CIRunID: &id, Targets: []string{repository}}
}

// String is the binding's audit and response label.
func (b Binding) String() string {
	switch b.Kind {
	case BindingCommand:
		return "command"
	case BindingTrusted:
		return "trusted"
	case BindingCIRun:
		return "ci_run"
	case BindingEdge:
		return "edge"
	case BindingLate:
		return "late"
	default:
		return "unsolicited"
	}
}

// unsolicitedRoles are the sensor roles whose job is to push results nobody
// asked for: collectors. Their unsolicited reports are applied (with the
// unsolicited limits) whatever the tenant's mode. CI runs are not sensors and
// never reach this gate (they use the ci_run binding).
var unsolicitedRoles = map[sensor.SensorType]bool{
	sensor.SensorTypeCollector: true,
}

// RoleMayPushUnsolicited reports whether a sensor of type t may push results
// without a command.
func RoleMayPushUnsolicited(t sensor.SensorType) bool { return unsolicitedRoles[t] }

// CommandTargets are the targets a command's payload names ("targets" and
// "target", the keys sensors read), trimmed and de-duplicated.
func CommandTargets(cmd *command.Command) []string {
	if cmd == nil {
		return nil
	}
	return command.PayloadTargets(cmd.Payload)
}

// coverTarget is one command target, parsed once.
type coverTarget struct {
	host   string // lower-case host or IP, no port, no trailing dot
	path   string // lower-case path without trailing "/" or ".git"
	prefix *netip.Prefix
}

// parseLocator splits a target or asset name ("https://Host:443/a/b.git",
// "host/a", "10.0.0.0/24", "git@host:org/repo") into host and path.
func parseLocator(s string) (host, path string) {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 && !strings.Contains(s[:at], "/") {
		s = s[at+1:] // user@host...
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	host, path = s, ""
	if i := strings.Index(s, "/"); i >= 0 {
		host, path = s[:i], s[i:]
	}
	// git@host:org/repo (scp-like): a colon followed by a non-port.
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.Contains(host, "]") && strings.Count(host, ":") == 1 {
		rest := host[i+1:]
		if rest != "" && strings.Trim(rest, "0123456789") != "" {
			path = "/" + rest + path
		}
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	path = strings.TrimSuffix(strings.TrimSuffix(path, "/"), ".git")
	return host, path
}

func newCoverTargets(targets []string) []coverTarget {
	out := make([]coverTarget, 0, len(targets))
	for _, t := range targets {
		if p, err := netip.ParsePrefix(strings.TrimSpace(t)); err == nil {
			pp := p.Masked()
			out = append(out, coverTarget{prefix: &pp})
			continue
		}
		host, path := parseLocator(t)
		if host == "" {
			continue
		}
		out = append(out, coverTarget{host: host, path: path})
	}
	return out
}

// coversLocator reports whether the target covers a host (and path).
func (t coverTarget) coversLocator(host, path string) bool {
	if t.prefix != nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return t.prefix.Contains(ip.Unmap())
		}
		return false
	}
	switch {
	case host == t.host:
		// A host-only target covers the whole host, and a host-level asset
		// (no path) is covered by any target on its host; an asset with a
		// path (a repository) must be the target's path or below it.
		return t.path == "" || path == "" || path == t.path || strings.HasPrefix(path, t.path+"/")
	case t.path == "" && strings.HasSuffix(host, "."+t.host):
		// A subdomain of a domain target.
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if tip, err := netip.ParseAddr(t.host); err == nil {
			return ip.Unmap() == tip.Unmap()
		}
	}
	return false
}

// namesLocator reports whether the target is this host (and path) itself,
// or a range that contains this address. A subdomain of a domain target is
// covered (coversLocator) but not named.
func (t coverTarget) namesLocator(host, path string) bool {
	if t.prefix != nil {
		return t.coversLocator(host, path)
	}
	if host == t.host {
		return t.path == "" || path == t.path
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if tip, err := netip.ParseAddr(t.host); err == nil {
			return ip.Unmap() == tip.Unmap()
		}
	}
	return false
}

// alterScope decides which existing assets one ingest may change, and so
// which human-resolved findings it may reopen. It is filled while the
// report's assets are processed.
type alterScope struct {
	all bool
	// templatePosture is the http_posture each web origin's template info
	// matches prove, by report asset ref (info_facts.go); applied by
	// sanitizeHTTPPosture.
	templatePosture map[string]map[string]any
	// factStored holds the indexes of the report findings whose template
	// fact left content on its asset (info_facts.go); routeInfoMatches
	// takes only those out of the findings.
	factStored map[int]bool
	// commandBound: the report names a command assigned to the submitting
	// sensor (BindingCommand). Only such reports may resolve findings on a
	// source's say-so (source_resolve.go).
	commandBound bool
	// commandTool and commandType are the bound command's tool and type
	// (BindingCommand only): what a source-asserted resolve must match.
	commandTool string
	commandType command.CommandType
	// commandID is the bound command (BindingCommand only).
	commandID *shared.ID
	targets   []coverTarget // set by setTargets, with places
	places    *coverPlaces  // the same targets, found by host or range
	// addrChunk: the bound scan command's targets are all addresses and
	// ranges, so the report may only name those addresses
	// (outsideAddressChunk).
	addrChunk bool
	// hostBound: the bound scan or retest command names at least one host
	// name and is not an address chunk, so located report assets must lie
	// inside its targets (job_bound.go, outsideJobTargets).
	hostBound bool
	// vouched are the addresses the report's in-bound assets state they
	// resolve to or are served from (primeJobBound).
	vouched map[string]bool
	// allowed are the persisted ids of the assets this report may change:
	// those it created and the existing ones its command covers.
	allowed map[shared.ID]bool
	// actor, when set, is the data scope of the person behind an upload
	// (Options.Actor): it reports whether they may change an existing asset.
	actor func(shared.ID) bool
	// seen are the persisted assets this ingest created or updated, by id:
	// whether it created them and their stored name and type. Attribution
	// (scan_attribution.go) reads them.
	seen map[shared.ID]seenAsset
	// untrusted are the tracked attributes the report's source may not
	// decide (RFC-069): an asset it creates does not take its claims.
	untrusted map[asset.TrackedAttribute]bool
	// lowersExposure: the report's source may lower an exposure (an
	// inventory source). False: a DNS name it calls not reachable starts as
	// unknown instead of private.
	lowersExposure bool
	// collector is a trusted collector's authority (collector_reports.go):
	// a complete report may change the existing assets its source owns.
	collector *collectorScope
	// viaCollector are the existing assets the report may change only
	// because its collector source owns them: their findings a person
	// resolved stay resolved.
	viaCollector map[shared.ID]bool
	// evidenceOnly: an edge report (BindingEdge). Its sightings of existing
	// findings keep their scan id, sensor and last-seen tool.
	evidenceOnly bool
}

// dropUntrustedClaims clears, on an asset this report creates, the tracked
// values its source is not trusted for. Criticality and exposure keep the
// creation value (an asset needs one); later reports of an untrusted
// source never change them.
func (s *alterScope) dropUntrustedClaims(a *asset.Asset) {
	if s == nil || a == nil {
		return
	}
	if !s.lowersExposure && a.Exposure() == asset.ExposurePrivate {
		a.SetExposure(asset.ExposureUnknown)
	}
	if s.untrusted[asset.AttrOwnerRef] {
		a.SetOwnerRef("")
	}
	if s.untrusted[asset.AttrDataClassification] {
		_ = a.SetDataClassification("")
	}
}

// seenAsset is one asset an ingest wrote.
type seenAsset struct {
	created bool
	name    string
	typ     asset.TypeRef
}

// note records an asset this ingest created or updated.
func (s *alterScope) note(a *asset.Asset, id shared.ID, created bool) {
	if s == nil || a == nil || id.IsZero() {
		return
	}
	if s.seen == nil {
		s.seen = map[shared.ID]seenAsset{}
	}
	prev, had := s.seen[id]
	s.seen[id] = seenAsset{created: created || (had && prev.created), name: a.Name(),
		typ: asset.TypeRef{Type: a.Type(), SubType: a.SubType()}}
}

// typedTarget reports whether an asset name is one of the bound command's
// targets itself (the same host, the same repository path, or an address
// inside a range the tenant listed), not a name found under one: what the
// tenant typed (research/22 E7).
func (s *alterScope) typedTarget(name string) bool {
	if s == nil || len(s.targets) == 0 {
		return false
	}
	host, path := parseLocator(name)
	for _, t := range s.targets {
		if t.namesLocator(host, path) {
			return true
		}
	}
	return false
}

// withActor limits the scope to the assets the upload's actor may change.
// Each decision is looked up once; a lookup error denies (fail closed).
func (s *alterScope) withActor(ctx context.Context, a ActorScope) *alterScope {
	if a == nil {
		return s
	}
	memo := map[shared.ID]bool{}
	s.actor = func(id shared.ID) bool {
		if ok, seen := memo[id]; seen {
			return ok
		}
		ids, err := a.AssetsInScope(ctx, []shared.ID{id})
		ok := err == nil && len(ids) == 1 && ids[0] == id
		memo[id] = ok
		return ok
	}
	return s
}

// actorRestricted reports whether an upload's actor limits this ingest.
func (s *alterScope) actorRestricted() bool { return s != nil && s.actor != nil }

// actorDenies reports whether the upload's actor may not change asset id.
func (s *alterScope) actorDenies(id shared.ID) bool {
	return s != nil && s.actor != nil && !s.actor(id)
}

// skipOutOfScope records a report asset the upload's actor may not change.
func skipOutOfScope(output *Output, ref string) {
	output.AssetsSkippedOutOfScope++
	if ref != "" {
		if output.OutOfScopeAssetRefs == nil {
			output.OutOfScopeAssetRefs = map[string]bool{}
		}
		output.OutOfScopeAssetRefs[ref] = true
	}
}

func newAlterScope(b Binding) *alterScope {
	s := &alterScope{allowed: map[shared.ID]bool{}}
	switch b.Kind {
	case BindingTrusted:
		s.all = true
	case BindingCommand:
		s.setTargets(b.Targets)
		s.commandBound = true
		s.addrChunk = b.CommandType == command.CommandTypeScan && addressChunk(s.targets)
		s.hostBound = jobBoundCommand(b.CommandType) && !s.addrChunk && hostTarget(s.targets)
		s.commandTool, s.commandType, s.commandID = b.Tool, b.CommandType, b.CommandID
	case BindingCIRun:
		s.setTargets(b.Targets)
	case BindingEdge, BindingLate:
		// A late report's targets bound what it may carry (late_apply.go,
		// held before ingest), never what existing assets it may change.
		s.evidenceOnly = true
	}
	return s
}

// fullScope is the scope of the trusted, public entry points.
func fullScope() *alterScope { return &alterScope{all: true, allowed: map[shared.ID]bool{}} }

// mayAlter reports whether the report may change the existing asset a.
func (s *alterScope) mayAlter(a *asset.Asset) bool {
	if a != nil && s.actorDenies(a.ID()) {
		return false
	}
	if s == nil || s.all {
		return true
	}
	if a == nil {
		return false
	}
	if s.coversLocated(a.Name(), a.Properties()) {
		return true
	}
	if s.collector.owns(a.ID()) {
		if s.viaCollector == nil {
			s.viaCollector = map[shared.ID]bool{}
		}
		s.viaCollector[a.ID()] = true
		return true
	}
	return false
}

// mayLinkName reports whether this report may add an edge from a stored DNS
// name it only mentions (a port scan's host name, linked to the address it
// scanned): whenever it may change the name, and for a report bound to a
// command assigned to its sensor, which reports the name it was given or
// resolved. An unsolicited report, or an upload whose actor may not change
// the name, adds none (RFC-040 §5.3).
func (s *alterScope) mayLinkName(a *asset.Asset) bool {
	if a == nil || s.actorDenies(a.ID()) {
		return false
	}
	return s.mayAlter(a) || (s != nil && s.commandBound)
}

// primeCollector looks up, in one call, whether the report's collector
// source owns these existing assets.
func (s *alterScope) primeCollector(existing map[string]*asset.Asset) {
	if s == nil || s.collector == nil || len(existing) == 0 {
		return
	}
	ids := make([]shared.ID, 0, len(existing))
	for _, a := range existing {
		ids = append(ids, a.ID())
	}
	s.collector.prime(ids)
}

// mayReopen reports whether a finding a person resolved on the persisted
// asset id may be reopened by this report: the assets it may change, except
// those it may change only as their collector source.
func (s *alterScope) mayReopen(id shared.ID) bool {
	if s != nil && s.viaCollector[id] {
		return false
	}
	return s.allowedAsset(id)
}

// coversLocated reports whether a target covers an asset with this name and
// these properties (its name, or one of its IP addresses).
func (s *alterScope) coversLocated(name string, properties map[string]any) bool {
	if s == nil || len(s.targets) == 0 {
		return false
	}
	if s.places.covers(parseLocator(name)) {
		return true
	}
	for _, ip := range ExtractAllIPs(properties, name) {
		if s.places.covers(strings.ToLower(ip), "") {
			return true
		}
	}
	return false
}

// setTargets sets what the scope covers.
func (s *alterScope) setTargets(targets []string) {
	s.targets = newCoverTargets(targets)
	s.places = newCoverPlaces(s.targets)
}

func (s *alterScope) allow(id shared.ID) {
	if s != nil && !id.IsZero() {
		s.allowed[id] = true
	}
}

// allowedAsset reports whether findings on the persisted asset id may be
// reopened after a person resolved them.
func (s *alterScope) allowedAsset(id shared.ID) bool {
	if s.actorDenies(id) {
		return false
	}
	return s == nil || s.all || s.allowed[id]
}

// addressChunk reports whether every target of a command is an address, an
// address range or a service on an address (and there is one): such a
// command can only observe those addresses.
func addressChunk(targets []coverTarget) bool {
	if len(targets) == 0 {
		return false
	}
	for _, t := range targets {
		if t.prefix != nil {
			continue
		}
		if _, err := netip.ParseAddr(t.host); err != nil || t.path != "" {
			return false
		}
	}
	return true
}

// reportedAddresses are the addresses a report asset names: its own name
// (or the host of a service or URL) when that is an address, and the
// addresses its properties list.
func reportedAddresses(name string, properties map[string]any) []string {
	var out []string
	if host, _ := parseLocator(name); host != "" {
		if _, err := netip.ParseAddr(host); err == nil {
			out = append(out, host)
		}
	}
	for _, key := range []string{asset.PropKeyIPAddresses, "ip", "ip_address", "host"} {
		for _, v := range asset.PropertyStrings(properties, key) {
			if _, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				out = append(out, strings.TrimSpace(v))
			}
		}
	}
	return out
}

// outsideAddressChunk reports whether a report asset lies outside the
// addresses its command was given (RFC-088): the command's targets are all
// addresses or ranges, the asset names at least one address, and none of
// them is a target or inside a target range. Such an asset is recorded as a
// discovery outside the targets (recordOutsideTargets), never dropped. An
// asset that names no address (a name seen in a certificate) is left to the
// other checks.
func (s *alterScope) outsideAddressChunk(name string, properties map[string]any) bool {
	if s == nil || !s.addrChunk {
		return false
	}
	addrs := reportedAddresses(name, properties)
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		for _, t := range s.targets {
			if t.coversLocator(strings.ToLower(a), "") {
				return false
			}
		}
	}
	return true
}
