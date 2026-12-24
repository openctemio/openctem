package admin

import (
	"strings"
	"testing"
)

func TestPlatformAIDestinationTarget(t *testing.T) {
	target := PlatformAIDestinationTarget("openai_compatible", "https://llm.example.com/v1", true, "0123456789abcdef")
	if !ApprovalPlatformAIDestination.IsValid() || !ApprovalPlatformAIDestination.ValidTarget(target) {
		t.Fatalf("own target must validate: %s", target)
	}
	for _, bad := range []string{"", "{}", `{"provider":"claude"}`, `{"provider":"claude","base_url":"","allow_private":false,"key_fp":"x","extra":1}`,
		`{"provider":"claude", "base_url":"", "allow_private":false, "key_fp":"x"}`, strings.Repeat("a", 400)} {
		if ApprovalPlatformAIDestination.ValidTarget(bad) {
			t.Fatalf("%q must not validate", bad)
		}
	}
	// A target from before sign-in and authority existed is still the same.
	if got := PlatformAIDestinationTargetVia("openai_compatible", "https://llm.example.com/v1", true, "0123456789abcdef", PlatformAIVia{}); got != target {
		t.Fatalf("the plain target changed: %s", got)
	}
	via := PlatformAIDestinationTargetVia("anthropic_compatible", "https://llm.example.com/v1", false, "", PlatformAIVia{SignIn: "none", CAFP: strings.Repeat("ab", 32)})
	if !ApprovalPlatformAIDestination.ValidTarget(via) {
		t.Fatalf("must validate: %s", via)
	}
	if got := PlatformAIDestinationLabel(via); got != "anthropic_compatible at llm.example.com, no key, sign-in none, own certificate authority (abababababab)" {
		t.Fatalf("label = %q", got)
	}
	headers := PlatformAIDestinationTargetVia("openai_compatible", "https://llm.example.com/v1", false, "0123456789abcdef",
		PlatformAIVia{HeadersFP: "00ff", HeaderNames: []string{"x-gateway-key", "x-route"}})
	if !ApprovalPlatformAIDestination.ValidTarget(headers) {
		t.Fatalf("must validate: %s", headers)
	}
	if got := PlatformAIDestinationLabel(headers); got != "openai_compatible at llm.example.com, key ending cdef, extra headers x-gateway-key x-route" {
		t.Fatalf("label = %q", got)
	}
	long := PlatformAIDestinationTarget("openai_compatible", "https://"+strings.Repeat("a", 400)+".example.com", false, "k")
	if !strings.HasPrefix(long, "sha256:") || !ApprovalPlatformAIDestination.ValidTarget(long) {
		t.Fatalf("long target must be the hash form: %s", long)
	}
	if got := PlatformAIDestinationLabel(target); got != "openai_compatible at llm.example.com, private network allowed, key ending cdef" {
		t.Fatalf("label = %q", got)
	}
	if PlatformAIDestinationLabel(long) != "" {
		t.Fatal("hash form has no label")
	}
}

// The SMTP login is part of the approved relay: the same host, port and
// security with another login is another target.
func TestPlatformEmailRelayTargetBindsTheLogin(t *testing.T) {
	a := PlatformEmailRelayTarget("smtp.example.com", 587, true, "mailer")
	if a == PlatformEmailRelayTarget("smtp.example.com", 587, true, "other") || a == PlatformEmailRelayTarget("smtp.example.com", 587, true, "") {
		t.Fatal("the login is not part of the target")
	}
	if strings.Contains(a, "password") {
		t.Fatal("no password in the target")
	}
}

func TestPlatformEmailRelayTarget(t *testing.T) {
	target := PlatformEmailRelayTarget("SMTP.Example.com", 587, true, " mailer ")
	if target != `{"host":"smtp.example.com","port":587,"security":"starttls","username":"mailer"}` {
		t.Fatalf("target = %s", target)
	}
	if !ApprovalPlatformEmailRelay.IsValid() || !ApprovalPlatformEmailRelay.ValidTarget(target) {
		t.Fatal("own target must validate")
	}
	for _, bad := range []string{"", "{}", `{"host":"x","port":0,"security":"none"}`, `{"host":"x","port":25,"security":"tls"}`,
		`{"host":"X","port":25,"security":"none"}`, `{"host":"x","port":25,"security":"none","extra":1}`,
		`{"host":"x","port":25,"security":"none","username":" padded "}`} {
		if ApprovalPlatformEmailRelay.ValidTarget(bad) {
			t.Fatalf("%q must not validate", bad)
		}
	}
	if got := PlatformEmailRelayLabel(target); got != "smtp.example.com port 587 with STARTTLS, signing in as mailer" {
		t.Fatalf("label = %q", got)
	}
	if got := PlatformEmailRelayLabel(PlatformEmailRelayTarget("m.example.com", 25, false, "")); got != "m.example.com port 25 without encryption, without a login" {
		t.Fatalf("label = %q", got)
	}
}

func TestPlatformEmailRelayTargetBindsTheCA(t *testing.T) {
	none := PlatformEmailRelayTarget("m.example.com", 587, true, "u")
	if none != PlatformEmailRelayTargetCA("m.example.com", 587, true, "u", "") || strings.Contains(none, "ca_fp") {
		t.Fatalf("no CA must keep the existing target form: %s", none)
	}
	a := PlatformEmailRelayTargetCA("m.example.com", 587, true, "u", "AABBCC")
	if a == none || a == PlatformEmailRelayTargetCA("m.example.com", 587, true, "u", "DDEEFF") {
		t.Fatal("the CA fingerprint must be part of the target")
	}
	if !ApprovalPlatformEmailRelay.ValidTarget(a) {
		t.Fatal("own CA target must validate")
	}
	if got := PlatformEmailRelayLabel(a); !strings.Contains(got, "internal CA bundle (aabbcc)") {
		t.Fatalf("label = %q", got)
	}
}
