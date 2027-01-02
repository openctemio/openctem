package sensor

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// SECURITY: the posture is a claim from an untrusted process. Only the closed
// values are kept; anything else is dropped, never stored.
func TestSanitizeManifestPosture(t *testing.T) {
	if SanitizeManifestPosture(nil) != nil {
		t.Fatal("nil posture")
	}
	got := SanitizeManifestPosture(&ManifestPosture{
		PlatformTLS: &PlatformTLSPosture{Pin: " Fingerprint "},
		Sandbox:     &SandboxPosture{Mode: "AUTO", Sandboxed: true, NetworkEnforced: true},
	})
	if got.PlatformTLS.Pin != PlatformPinFingerprint || got.Sandbox.Mode != SandboxModeAuto || !got.Sandbox.NetworkEnforced || !got.Sandbox.Sandboxed {
		t.Fatalf("valid posture changed: %+v %+v", got.PlatformTLS, got.Sandbox)
	}
	odd := SanitizeManifestPosture(&ManifestPosture{
		PlatformTLS: &PlatformTLSPosture{Pin: "trust-me<script>"},
		Sandbox:     &SandboxPosture{Mode: "maximum", NetworkEnforced: false},
	})
	if odd.PlatformTLS != nil || odd.Sandbox == nil || odd.Sandbox.Mode != "" {
		t.Fatalf("unknown values kept: %+v %+v", odd.PlatformTLS, odd.Sandbox)
	}
	if SanitizeManifestPosture(&ManifestPosture{PlatformTLS: &PlatformTLSPosture{Pin: "other"}}) != nil {
		t.Fatal("a posture with nothing valid is kept")
	}
}

func TestSanitizeLocalPolicyReport_KeepsRequired(t *testing.T) {
	if r := SanitizeLocalPolicyReport(&LocalPolicyReport{State: "absent", Required: true}); r == nil || !r.Required {
		t.Fatalf("required dropped: %+v", r)
	}
	if r := SanitizeLocalPolicyReport(&LocalPolicyReport{State: "absent"}); r == nil || r.Required {
		t.Fatalf("required invented: %+v", r)
	}
	raw, _ := json.Marshal(SanitizeLocalPolicyReport(&LocalPolicyReport{State: "absent"}))
	if !strings.Contains(string(raw), `"required":false`) {
		t.Fatalf("required not serialized: %s", raw)
	}
}

func TestManifest_PostureMemberSanitized(t *testing.T) {
	raw := []byte(`{"schema":1,"tools":[],"local_policy":{"state":"absent","required":true},
		"posture":{"platform_tls":{"pin":"ca_file"},"sandbox":{"mode":"bogus","sandboxed":true,"network_enforced":false},"extra":1}}`)
	m, _, ignored, err := ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(ignored, func(i ManifestIgnored) bool { return i.Path == "posture" }) {
		t.Fatalf("posture is ignored as unknown: %+v", ignored)
	}
	out, _ := m.Sanitized(CapabilityReport{}, time.Now())
	if out.Posture == nil || out.Posture.PlatformTLS.Pin != PlatformPinCAFile || out.Posture.Sandbox.Mode != "" || out.Posture.Sandbox.NetworkEnforced {
		t.Fatalf("stored posture %+v", out.Posture)
	}
	if out.LocalPolicy == nil || !out.LocalPolicy.Required {
		t.Fatalf("stored local policy %+v", out.LocalPolicy)
	}
	doc, _ := json.Marshal(out)
	if strings.Contains(string(doc), "bogus") || strings.Contains(string(doc), "extra") {
		t.Fatalf("stored document keeps unknown values: %s", doc)
	}
}

func TestDerivePosture(t *testing.T) {
	f, tr := false, true
	confined := &ManifestPosture{PlatformTLS: &PlatformTLSPosture{Pin: PlatformPinFingerprint}, Sandbox: &SandboxPosture{NetworkEnforced: true}}
	weak := &ManifestPosture{PlatformTLS: &PlatformTLSPosture{Pin: PlatformPinNone}, Sandbox: &SandboxPosture{NetworkEnforced: false}}
	cases := []struct {
		name       string
		in         PostureInput
		lp, pin    string
		net        *bool
		unhardened []string
	}{
		{"never connected", PostureInput{}, PostureLocalPolicyUnknown, PlatformPinUnknown, nil, []string{}},
		{"old sdk, seen", PostureInput{Seen: true}, PostureLocalPolicyUnknown, PlatformPinUnknown, nil,
			[]string{UnhardenedPolicyNone, UnhardenedBearerKey}},
		{"legacy", PostureInput{Seen: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyAbsent}, Posture: weak},
			PostureLocalPolicyAbsentLegacy, PlatformPinNone, &f,
			[]string{UnhardenedPinNone, UnhardenedNetworkUnenforced, UnhardenedBearerKey}},
		// The one-line install writes no policy file and requires none: it
		// follows the platform's scope, which is not a weakness.
		{"one-line install", PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyAbsent}, Posture: confined},
			PostureLocalPolicyAbsentLegacy, PlatformPinFingerprint, &tr, []string{}},
		{"no policy, no pin", PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyAbsent},
			Posture: &ManifestPosture{PlatformTLS: &PlatformTLSPosture{Pin: PlatformPinNone}}},
			PostureLocalPolicyAbsentLegacy, PlatformPinNone, nil, []string{UnhardenedPinNone}},
		{"fails closed", PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyAbsent, Required: true}},
			PostureLocalPolicyAbsentRequired, PlatformPinUnknown, nil, []string{}},
		{"hardened", PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyEnforced, KillSwitch: true}, Posture: confined},
			PostureLocalPolicyEnforced, PlatformPinFingerprint, &tr, []string{}},
		{"unsanitized input", PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyEnforced},
			Posture: &ManifestPosture{PlatformTLS: &PlatformTLSPosture{Pin: "whatever"}}},
			PostureLocalPolicyEnforced, PlatformPinUnknown, nil, []string{}},
	}
	for _, c := range cases {
		got := DerivePosture(c.in)
		if got.LocalPolicy != c.lp || got.PlatformPin != c.pin || (got.NetworkEnforced == nil) != (c.net == nil) ||
			(c.net != nil && *got.NetworkEnforced != *c.net) || !slices.Equal(got.Unhardened, c.unhardened) || got.Unhardened == nil {
			t.Errorf("%s: %+v (network %v)", c.name, got, got.NetworkEnforced)
		}
	}
	for _, r := range DerivePosture(cases[2].in).Unhardened {
		if !slices.Contains(UnhardenedKinds(), r) {
			t.Errorf("reason %q outside the closed set", r)
		}
	}
}

// A sensor that runs its tools without the sandbox is flagged, whether it
// refuses its active tools for it or its operator acknowledged it; values
// outside the closed set, and an "unconfined" next to a sandboxed run, are
// dropped.
func TestDerivePosture_ToolsUnconfined(t *testing.T) {
	seen := func(sb *SandboxPosture) PostureInput {
		return PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyEnforced},
			Posture: &ManifestPosture{PlatformTLS: &PlatformTLSPosture{Pin: PlatformPinFingerprint}, Sandbox: sb}}
	}
	for _, c := range []struct {
		name       string
		sb         *SandboxPosture
		want       string
		unhardened []string
	}{
		{"macOS default", &SandboxPosture{Mode: "auto", Unconfined: "refused"}, ToolsUnconfinedRefused,
			[]string{UnhardenedToolsUnconfined, UnhardenedNetworkUnenforced}},
		{"sandbox off", &SandboxPosture{Mode: "off", Unconfined: "Acknowledged"}, ToolsUnconfinedAcknowledged,
			[]string{UnhardenedToolsUnconfined, UnhardenedNetworkUnenforced}},
		{"sandboxed", &SandboxPosture{Mode: "auto", Sandboxed: true, NetworkEnforced: true, Unconfined: "refused"}, "", []string{}},
		{"unknown value", &SandboxPosture{Mode: "auto", NetworkEnforced: true, Unconfined: "whatever"}, "", []string{}},
		{"older sensor", &SandboxPosture{Mode: "auto", NetworkEnforced: true}, "", []string{}},
	} {
		got := DerivePosture(seen(c.sb))
		if got.ToolsUnconfined != c.want || !slices.Equal(got.Unhardened, c.unhardened) {
			t.Errorf("%s: %+v", c.name, got)
		}
		for _, r := range got.Unhardened {
			if !slices.Contains(UnhardenedKinds(), r) {
				t.Errorf("%s: reason %q outside the closed set", c.name, r)
			}
		}
	}
}

// A sensor that checks no job signature (signed jobs off) is flagged
// jobs_unsigned; required and verified_when_present are shown as reported;
// a value outside the closed set is dropped (unknown).
func TestDerivePosture_SignedJobs(t *testing.T) {
	base := PostureInput{Seen: true, KeyBound: true, LocalPolicy: &LocalPolicyReport{State: LocalPolicyEnforced}}
	for signed, want := range map[string]struct {
		shown  string
		reason bool
	}{
		"off":                   {SignedJobsOff, true},
		" OFF ":                 {SignedJobsOff, true},
		"required":              {SignedJobsRequired, false},
		"verified_when_present": {SignedJobsVerifiedWhenPresent, false},
		"bogus":                 {SignedJobsUnknown, false},
	} {
		in := base
		in.Posture = SanitizeManifestPosture(&ManifestPosture{Jobs: &JobsPosture{Signed: signed}})
		got := DerivePosture(in)
		if got.SignedJobs != want.shown || slices.Contains(got.Unhardened, UnhardenedJobsUnsigned) != want.reason {
			t.Errorf("%q: %+v", signed, got)
		}
	}
	if got := DerivePosture(base); got.SignedJobs != SignedJobsUnknown || len(got.Unhardened) != 0 {
		t.Errorf("not reported: %+v", got)
	}
	if !slices.Contains(UnhardenedKinds(), UnhardenedJobsUnsigned) {
		t.Error("jobs_unsigned is not in UnhardenedKinds")
	}
}
