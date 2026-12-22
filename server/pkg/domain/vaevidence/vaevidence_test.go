package vaevidence

import (
	"testing"
	"time"
)

var (
	t0      = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	modDate = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	feed    = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
)

func baseFinding() Finding {
	return Finding{
		ID:            "f1",
		Identity:      Identity{IP: "198.51.100.10", Repository: "1", HostUUID: "host-a"},
		IdentityKnown: true,
		PluginID:      "12345",
		Port:          445,
		Proto:         "tcp",
		PluginType:    "local",
		PluginFamily:  "Windows",
		PluginModDate: modDate,
		LastSeen:      t0,
	}
}

func goodCheck() HostCheck {
	return HostCheck{
		ID:             "c1",
		Identity:       Identity{IP: "198.51.100.10", Repository: "1", HostUUID: "host-a"},
		CheckedAt:      t0.Add(24 * time.Hour),
		Completed:      true,
		Alive:          true,
		Credential:     CredentialYes,
		FeedVersion:    feed,
		PolicyFamilies: []string{"Windows"},
		PolicyComplete: true,
		OpenPorts:      []string{"445/tcp"},
		Found:          []string{"19506:0/tcp"},
		FoundComplete:  true,
	}
}

func TestVerify(t *testing.T) {
	rot := Options{RotationRepositories: map[string]bool{"9": true}}
	cases := []struct {
		name   string
		f      func(*Finding)
		c      func(*HostCheck)
		trig   Trigger
		opt    Options
		result string
		reason string
	}{
		{name: "every rule holds: fixed", result: ResultFixed},
		{name: "still reported", c: func(c *HostCheck) { c.Found = append(c.Found, "12345:445/tcp") }, result: ResultStillFound, reason: ReasonSourceStillListed},
		{name: "check older than the last sighting", c: func(c *HostCheck) { c.CheckedAt = t0 }, result: ResultNotVerified, reason: ReasonNoCheck},
		{name: "scan did not finish", c: func(c *HostCheck) { c.Completed = false }, result: ResultNotVerified, reason: ReasonScanIncomplete},
		{name: "host down", c: func(c *HostCheck) { c.Alive = false }, result: ResultNotVerified, reason: ReasonHostDown},
		{name: "local check, login failed", c: func(c *HostCheck) { c.Credential = CredentialFailed }, result: ResultNotVerified, reason: ReasonLoginFailed},
		{name: "local check, no credentials", c: func(c *HostCheck) { c.Credential = CredentialNo }, result: ResultNotVerified, reason: ReasonLoginFailed},
		{name: "remote check needs no login", f: func(f *Finding) { f.PluginType = "remote" }, c: func(c *HostCheck) { c.Credential = CredentialNo }, result: ResultFixed},
		{name: "unknown type without login", f: func(f *Finding) { f.PluginType = "" }, c: func(c *HostCheck) { c.Credential = CredentialUnknown }, result: ResultNotVerified, reason: ReasonPluginUnknown},
		{name: "passive check never proves absence", f: func(f *Finding) { f.PluginType = "passive" }, result: ResultNotVerified, reason: ReasonPassiveCheck},
		{name: "not in the policy", c: func(c *HostCheck) { c.PolicyFamilies = []string{"Web Servers"} }, result: ResultNotVerified, reason: ReasonNotInPolicy},
		{name: "plugin enabled one by one", c: func(c *HostCheck) { c.PolicyFamilies, c.PolicyPlugins = nil, []string{"12345"} }, result: ResultFixed},
		{name: "feed older than the check", c: func(c *HostCheck) { c.FeedVersion = modDate.Add(-time.Hour) }, result: ResultNotVerified, reason: ReasonFeedOlder},
		{name: "feed unknown", c: func(c *HostCheck) { c.FeedVersion = time.Time{} }, result: ResultNotVerified, reason: ReasonFeedOlder},
		{name: "plugin date unknown", f: func(f *Finding) { f.PluginModDate = time.Time{} }, result: ResultNotVerified, reason: ReasonPluginUnknown},
		{name: "port closed", c: func(c *HostCheck) { c.OpenPorts = []string{"3389/tcp"} }, result: ResultNotVerified, reason: ReasonPortNotOpen},
		{name: "port-less finding needs no port", f: func(f *Finding) { f.Port = 0 }, c: func(c *HostCheck) { c.OpenPorts = nil }, result: ResultFixed},
		{name: "rescan with an incomplete list", c: func(c *HostCheck) { c.FoundComplete = false }, result: ResultNotVerified, reason: ReasonResultIncomplete},
		{name: "mitigated: the source's statement stands for the list", c: func(c *HostCheck) { c.FoundComplete = false }, trig: TriggerMitigated, result: ResultFixed},
		{name: "mitigated: still needs a credentialed check", c: func(c *HostCheck) { c.Credential = CredentialFailed }, trig: TriggerMitigated, result: ResultNotVerified, reason: ReasonLoginFailed},
		// Identity.
		{name: "DHCP: another host id on the address", c: func(c *HostCheck) { c.Identity.HostUUID = "host-b" }, result: ResultNotVerified, reason: ReasonDifferentMachine},
		{name: "reimaged: new host id, same address", c: func(c *HostCheck) { c.Identity.HostUUID = "host-new"; c.Identity.MACs = []string{"00:11:22:33:44:55"} }, result: ResultNotVerified, reason: ReasonDifferentMachine},
		{name: "host moved to another address, same host id", c: func(c *HostCheck) { c.Identity.IP = "198.51.100.77" }, result: ResultFixed},
		{name: "MAC match without host ids", f: func(f *Finding) { f.Identity.HostUUID, f.Identity.MACs = "", []string{"aa:bb:cc:dd:ee:ff"} }, c: func(c *HostCheck) { c.Identity.HostUUID, c.Identity.MACs = "", []string{"AA:BB:CC:DD:EE:FF"} }, result: ResultFixed},
		{name: "MAC mismatch", f: func(f *Finding) { f.Identity.HostUUID, f.Identity.MACs = "", []string{"aa:bb:cc:dd:ee:ff"} }, c: func(c *HostCheck) { c.Identity.HostUUID, c.Identity.MACs = "", []string{"aa:bb:cc:dd:ee:00"} }, result: ResultNotVerified, reason: ReasonDifferentMachine},
		{name: "address only, same repository", f: func(f *Finding) { f.Identity.HostUUID = "" }, c: func(c *HostCheck) { c.Identity.HostUUID = "" }, result: ResultFixed},
		{name: "address only, another repository (overlapping range)", f: func(f *Finding) { f.Identity.HostUUID = "" }, c: func(c *HostCheck) { c.Identity.HostUUID, c.Identity.Repository = "", "2" }, result: ResultNotVerified, reason: ReasonDifferentMachine},
		{name: "address only, into the rotation repository", f: func(f *Finding) { f.Identity.HostUUID = "" }, c: func(c *HostCheck) { c.Identity.HostUUID, c.Identity.Repository = "", "9" }, opt: rot, result: ResultFixed},
		{name: "address only on the finding, host id on the check", f: func(f *Finding) { f.Identity.HostUUID = "" }, result: ResultNotVerified, reason: ReasonIdentityUnknown},
		{name: "legacy finding cannot be tied to a check with a host id", f: func(f *Finding) { f.Identity.HostUUID, f.IdentityKnown = "", false }, result: ResultNotVerified, reason: ReasonIdentityUnknown},
		{name: "legacy finding, check without strong id", f: func(f *Finding) { f.Identity.HostUUID, f.IdentityKnown = "", false }, c: func(c *HostCheck) { c.Identity.HostUUID = "" }, result: ResultFixed},
		{name: "different address, no ids", f: func(f *Finding) { f.Identity.HostUUID = "" }, c: func(c *HostCheck) { c.Identity.HostUUID, c.Identity.IP = "", "198.51.100.11" }, result: ResultNotVerified, reason: ReasonDifferentMachine},
		{name: "same name, another repository", f: func(f *Finding) { f.Identity.HostUUID, f.Identity.FQDN = "", "srv.example.com" }, c: func(c *HostCheck) {
			c.Identity.HostUUID, c.Identity.FQDN, c.Identity.Repository = "", "srv.example.com", "2"
		}, result: ResultNotVerified, reason: ReasonDifferentMachine},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := baseFinding(), goodCheck()
			if tc.f != nil {
				tc.f(&f)
			}
			if tc.c != nil {
				tc.c(&c)
			}
			got := Verify(f, []HostCheck{c}, tc.trig, tc.opt)
			if got.Result != tc.result || (tc.reason != "" && got.Reason != tc.reason) {
				t.Fatalf("got %s/%s, want %s/%s", got.Result, got.Reason, tc.result, tc.reason)
			}
			if got.Result == ResultFixed && got.CheckID != "c1" {
				t.Fatalf("fixed must name its check, got %q", got.CheckID)
			}
		})
	}
}

func TestVerifyNoChecks(t *testing.T) {
	got := Verify(baseFinding(), nil, TriggerRescan, Options{})
	if got.Result != ResultNotVerified || got.Reason != ReasonNoCheck {
		t.Fatalf("got %+v", got)
	}
}

// An earlier check after the last sighting proved it absent; a newer one
// could not log in. Nothing saw it since: fixed, resting on the earlier one.
func TestVerifyAnyPassingCheckAfterTheSighting(t *testing.T) {
	good := goodCheck()
	bad := goodCheck()
	bad.ID, bad.CheckedAt, bad.Credential = "c2", good.CheckedAt.Add(time.Hour), CredentialFailed
	got := Verify(baseFinding(), []HostCheck{bad, good}, TriggerRescan, Options{})
	if got.Result != ResultFixed || got.CheckID != "c1" {
		t.Fatalf("got %+v", got)
	}
}

// The newest failing check of the same machine gives the reason, not a
// check of another machine.
func TestVerifyReasonFromNewestSameMachine(t *testing.T) {
	down := goodCheck()
	down.Alive = false
	other := goodCheck()
	other.ID, other.CheckedAt, other.Identity.HostUUID = "c9", down.CheckedAt.Add(time.Hour), "host-b"
	got := Verify(baseFinding(), []HostCheck{down, other}, TriggerRescan, Options{})
	if got.Result != ResultNotVerified || got.Reason != ReasonHostDown || got.CheckID != "c1" {
		t.Fatalf("got %+v", got)
	}
}

func TestFoundKey(t *testing.T) {
	if got := FoundKey(" 19506 ", 0, ""); got != "19506:0/tcp" {
		t.Fatalf("got %q", got)
	}
	if got := FoundKey("1", 161, "UDP"); got != "1:161/udp" {
		t.Fatalf("got %q", got)
	}
}
