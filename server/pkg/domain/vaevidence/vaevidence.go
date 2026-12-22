// Package vaevidence decides whether a network vulnerability scanner's
// finding is really fixed, from per-host evidence the scanner reported
// (docs/architecture/tenable-sc-connector.md, "Closing by evidence").
//
// A source that rescans hosts (a Tenable.sc connector) says two kinds of
// things that may close a finding: "this vulnerability is mitigated" (its own
// database moved it) and, by absence, "the rescan of this host did not report
// it". Neither proves anything on its own: a scan that could not log in, ran
// a policy without the check, used an old plugin feed, did not reach the
// port, or reached another machine at the same address reports nothing
// either. Verify closes a finding only when a host check of the same machine,
// newer than the finding's last sighting, proves that the check really ran.
package vaevidence

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Credential states of a host check.
const (
	CredentialYes     = "yes"     // credentialed checks ran
	CredentialNo      = "no"      // the scan had no credentials for the host
	CredentialFailed  = "failed"  // credentials were given and the login failed
	CredentialUnknown = "unknown" // the scan did not say
)

// Results of one evaluation.
const (
	ResultFixed       = "fixed"        // proven not found by a check that really ran
	ResultStillFound  = "still_found"  // the check reported it again
	ResultNotVerified = "not_verified" // nothing proves it either way; Reason says why
)

// Reasons a finding stays open (stable codes; the web shows plain words).
const (
	ReasonNoCheck           = "no_check"            // no host check of this machine since the last sighting
	ReasonDifferentMachine  = "different_machine"   // the address belongs to another machine now
	ReasonScanIncomplete    = "scan_incomplete"     // the scan did not finish for this host
	ReasonHostDown          = "host_down"           // the host did not answer
	ReasonLoginFailed       = "login_failed"        // local check, the login failed or there were no credentials
	ReasonNotInPolicy       = "not_in_policy"       // the check was not part of the scan policy (or the policy is unknown)
	ReasonFeedOlder         = "feed_older"          // the scan's plugin feed is older than the check
	ReasonPluginUnknown     = "plugin_unknown"      // the check's type or date is not known yet
	ReasonPortNotOpen       = "port_not_open"       // the port of the finding was not seen open
	ReasonResultIncomplete  = "result_incomplete"   // the host's list of reported checks is incomplete
	ReasonPassiveCheck      = "passive_check"       // a passive or event check: absence proves nothing
	ReasonIdentityUnknown   = "identity_unknown"    // the finding's machine is not known well enough
	ReasonSourceStillListed = "source_still_listed" // the check reported it again (still_found)
)

// Identity is what a scanner says about a machine.
type Identity struct {
	IP         string
	Repository string
	HostUUID   string
	MACs       []string
	FQDN       string
	NetBIOS    string
}

func (i Identity) strong() bool { return i.HostUUID != "" || len(i.MACs) > 0 }

// HostCheck is one scan of one machine, as its scanner reported it.
type HostCheck struct {
	ID string
	// ScanRef is the scanner's own reference of the scan (a Tenable.sc scan
	// result id), "" when it gave none.
	ScanRef   string
	Identity  Identity
	CheckedAt time.Time
	// Completed: the scan finished and its result was imported for this
	// host. Alive: the host answered.
	Completed bool
	Alive     bool
	// Credential is one of the Credential constants.
	Credential string
	// FeedVersion is the plugin feed the scan ran with (zero: unknown).
	FeedVersion time.Time
	// PolicyRef names the scan policy (the scanner's id or name).
	PolicyRef string
	// PolicyFamilies are the plugin families the policy enables as a whole,
	// PolicyPlugins the checks it enables one by one. PolicyComplete: both
	// lists are complete (else a check missing from them is unknown).
	PolicyFamilies []string
	PolicyPlugins  []string
	PolicyComplete bool
	// OpenPorts ("445/tcp") the scan saw open on the host.
	OpenPorts []string
	// Found are the checks the scan reported for the host ("<plugin>:<port>/<proto>");
	// FoundComplete: the list is complete.
	Found         []string
	FoundComplete bool
}

// Finding is what Verify needs to know about one open finding.
type Finding struct {
	ID string
	// Identity of the machine the finding was last seen on, and whether it
	// was recorded at that sighting (false: derived from the asset later).
	Identity      Identity
	IdentityKnown bool
	PluginID      string
	Port          int
	Proto         string
	// PluginType: remote, local, combined, passive, event ("" unknown).
	PluginType   string
	PluginFamily string
	// PluginModDate: when the check last changed (zero: unknown).
	PluginModDate time.Time
	// LastSeen is when the source last reported it (the source's clock).
	LastSeen time.Time
}

// Key is what the platform remembers of one sighting of a finding: the
// machine it was seen on and its check. Recorded at every sighting and every
// mitigated row, keyed by the finding's fingerprint.
type Key struct {
	Fingerprint    string
	Identity       Identity
	PluginID       string
	Port           int
	Proto          string
	PluginType     string
	PluginFamily   string
	PluginModDate  time.Time
	SourceLastSeen time.Time
}

// Trigger is what asked for the evaluation.
type Trigger int

// Trigger names as stored.
const (
	TriggerNameRescan    = "rescan"
	TriggerNameMitigated = "mitigated"
)

// Name is the stored name of the trigger.
func (t Trigger) Name() string {
	if t == TriggerMitigated {
		return TriggerNameMitigated
	}
	return TriggerNameRescan
}

const (
	// TriggerRescan: a rescan of the host did not report the finding.
	TriggerRescan Trigger = iota
	// TriggerMitigated: the source said the finding is mitigated; its own
	// statement stands for the absence, the host check must prove the
	// scan behind it really checked.
	TriggerMitigated
)

// Options are the connector facts an evaluation needs.
type Options struct {
	// RotationRepositories are repositories the connector's license rotation
	// scans into: the same address there is the same network as elsewhere,
	// so an address match may cross into them.
	RotationRepositories map[string]bool
}

// Result is the outcome for one finding.
type Result struct {
	FindingID string
	Result    string
	Reason    string
	// CheckID and CheckedAt name the host check the result rests on (empty
	// when there was none).
	CheckID   string
	CheckedAt time.Time
}

// Verify evaluates one finding against the host checks of its machine
// (any order). A finding is fixed when at least one check newer than its last
// sighting, of the same machine, passes every rule; otherwise the newest such
// check gives the reason. Pure.
func Verify(f Finding, checks []HostCheck, trig Trigger, opt Options) Result {
	out := Result{FindingID: f.ID, Result: ResultNotVerified, Reason: ReasonNoCheck}
	var newest *HostCheck
	newestReason := ""
	sameMachineSeen := false
	differentMachine := false
	for i := range checks {
		c := &checks[i]
		if c.CheckedAt.IsZero() || !c.CheckedAt.After(f.LastSeen) {
			continue
		}
		switch sameMachine(f, c.Identity, opt) {
		case identityDifferent:
			differentMachine = true
			continue
		case identityUnknown:
			if newest == nil || c.CheckedAt.After(newest.CheckedAt) {
				newest, newestReason = c, ReasonIdentityUnknown
			}
			continue
		}
		sameMachineSeen = true
		res, reason := evaluate(f, c, trig)
		if res == ResultFixed {
			if out.Result != ResultFixed || c.CheckedAt.After(out.CheckedAt) {
				out = Result{FindingID: f.ID, Result: ResultFixed, CheckID: c.ID, CheckedAt: c.CheckedAt}
			}
			continue
		}
		if newest == nil || newestReason == ReasonIdentityUnknown || c.CheckedAt.After(newest.CheckedAt) {
			newest, newestReason = c, reason
			if res == ResultStillFound {
				newestReason = ReasonSourceStillListed
			}
		}
	}
	if out.Result == ResultFixed {
		return out
	}
	switch {
	case newest != nil:
		out.CheckID, out.CheckedAt, out.Reason = newest.ID, newest.CheckedAt, newestReason
		if newestReason == ReasonSourceStillListed {
			out.Result = ResultStillFound
		}
	case differentMachine && !sameMachineSeen:
		out.Reason = ReasonDifferentMachine
	}
	return out
}

type identityMatch int

const (
	identitySame identityMatch = iota
	identityDifferent
	identityUnknown
)

// sameMachine compares the finding's machine with a check's, strongest
// evidence first: host UUID, then MAC, then names, then the address within
// one repository (a rotation repository counts as the same network).
func sameMachine(f Finding, c Identity, opt Options) identityMatch {
	a := f.Identity
	if a.HostUUID != "" && c.HostUUID != "" {
		return boolMatch(strings.EqualFold(a.HostUUID, c.HostUUID))
	}
	if len(a.MACs) > 0 && len(c.MACs) > 0 {
		for _, m := range a.MACs {
			if slices.ContainsFunc(c.MACs, func(x string) bool { return strings.EqualFold(x, m) }) {
				return identitySame
			}
		}
		return identityDifferent
	}
	// A legacy finding (identity derived from its asset, not recorded at a
	// sighting) does not know whether its machine had a host id: a check
	// that has one cannot be tied to it by weaker evidence.
	if !f.IdentityKnown && c.strong() {
		return identityUnknown
	}
	if a.FQDN != "" && c.FQDN != "" {
		return boolMatch(strings.EqualFold(a.FQDN, c.FQDN) && sameAddressSpace(a, c, opt))
	}
	if a.NetBIOS != "" && c.NetBIOS != "" {
		return boolMatch(strings.EqualFold(a.NetBIOS, c.NetBIOS) && sameAddressSpace(a, c, opt))
	}
	if a.IP == "" || c.IP == "" {
		return identityUnknown
	}
	if a.IP != c.IP {
		return identityDifferent
	}
	if a.strong() != c.strong() && f.IdentityKnown {
		// One side knows a host id or MAC and the other does not: another
		// machine may have taken the address.
		return identityUnknown
	}
	return boolMatch(sameAddressSpace(a, c, opt))
}

// sameAddressSpace: two repositories may hold the same private range of two
// different networks; an address means the same machine only within one
// repository, or between a repository and a rotation repository.
func sameAddressSpace(a, c Identity, opt Options) bool {
	if a.Repository == "" || c.Repository == "" || a.Repository == c.Repository {
		return true
	}
	return opt.RotationRepositories[a.Repository] || opt.RotationRepositories[c.Repository]
}

func boolMatch(ok bool) identityMatch {
	if ok {
		return identitySame
	}
	return identityDifferent
}

// evaluate applies the evidence rules to one check of the same machine.
func evaluate(f Finding, c *HostCheck, trig Trigger) (result, reason string) {
	if !c.Completed {
		return ResultNotVerified, ReasonScanIncomplete
	}
	if !c.Alive {
		return ResultNotVerified, ReasonHostDown
	}
	switch strings.ToLower(f.PluginType) {
	case "passive", "event":
		return ResultNotVerified, ReasonPassiveCheck
	case "remote":
	case "local", "combined":
		if c.Credential != CredentialYes {
			return ResultNotVerified, ReasonLoginFailed
		}
	default:
		// Unknown type: only a credentialed check proves a local one, and
		// an unknown one may be local.
		if c.Credential != CredentialYes {
			return ResultNotVerified, ReasonPluginUnknown
		}
	}
	if !inPolicy(f, c) {
		return ResultNotVerified, ReasonNotInPolicy
	}
	if f.PluginModDate.IsZero() {
		return ResultNotVerified, ReasonPluginUnknown
	}
	if c.FeedVersion.IsZero() || c.FeedVersion.Before(f.PluginModDate) {
		return ResultNotVerified, ReasonFeedOlder
	}
	// A closed or filtered port may mean the service was removed, or that
	// the scan did not reach it: either way the check did not run there.
	if f.Port > 0 && !slices.Contains(c.OpenPorts, portKey(f.Port, f.Proto)) {
		return ResultNotVerified, ReasonPortNotOpen
	}
	key := FoundKey(f.PluginID, f.Port, f.Proto)
	if slices.Contains(c.Found, key) {
		return ResultStillFound, ""
	}
	if trig == TriggerRescan && !c.FoundComplete {
		return ResultNotVerified, ReasonResultIncomplete
	}
	return ResultFixed, ""
}

func inPolicy(f Finding, c *HostCheck) bool {
	if f.PluginID != "" && slices.Contains(c.PolicyPlugins, f.PluginID) {
		return true
	}
	if f.PluginFamily != "" && slices.ContainsFunc(c.PolicyFamilies, func(x string) bool { return strings.EqualFold(x, f.PluginFamily) }) {
		return true
	}
	return false
}

// FoundKey is the spelling of one reported check in HostCheck.Found:
// "<plugin>:<port>/<proto>", port 0 and proto "tcp" when the check names no
// port.
func FoundKey(pluginID string, port int, proto string) string {
	return strings.TrimSpace(pluginID) + ":" + portKey(port, proto)
}

func portKey(port int, proto string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		p = "tcp"
	}
	return strconv.Itoa(port) + "/" + p
}

// PortKey is the spelling of one open port in HostCheck.OpenPorts.
func PortKey(port int, proto string) string { return portKey(port, proto) }
