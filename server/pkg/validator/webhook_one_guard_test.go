package validator

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Integration and webhook URLs are judged by the one address guard the
// guarded HTTP client dials through (pkg/httpsec, from the shared address
// scope), for a typed address as for a resolved name. The literal-address
// path used its own, shorter list and let shared address space, the IETF
// protocol range and NAT64/6to4 forms through; documentation ranges stay
// public addresses there (examples and tests use them), as everywhere else.
func TestValidateWebhookURL_LiteralAddressesUseTheSharedGuard(t *testing.T) {
	for _, tc := range []struct {
		url     string
		blocked bool
	}{
		{"https://100.64.0.1/hook", true},           // shared address space (CGNAT)
		{"https://192.0.0.8/hook", true},            // IETF protocol assignments
		{"https://198.18.0.1/hook", true},           // benchmarking
		{"https://[64:ff9b::a9fe:a9fe]/hook", true}, // NAT64 form of the metadata address
		{"https://[2002:a9fe:a9fe::1]/hook", true},  // 6to4 form of the metadata address
		{"https://10.1.2.3/hook", true},
		{"https://169.254.169.254/latest", true},
		{"https://192.0.2.10/hook", false},     // documentation range: public by the shared definition
		{"https://[2001:db8::10]/hook", false}, // documentation range
		{"https://198.51.100.7/hook", false},
	} {
		err := ValidateWebhookURL(tc.url, httpsec.ClassNotifications)
		if (err != nil) != tc.blocked {
			t.Errorf("%s: err %v, want blocked=%v", tc.url, err, tc.blocked)
		}
	}
}

// A name that does not resolve is told so, in the same words as a name that
// resolves to a blocked address: two answers would tell which names exist
// inside the platform's network.
func TestValidateWebhookURL_UnresolvableAndBlockedNamesAnswerAlike(t *testing.T) {
	missing := ValidateWebhookURL("https://no-such-host.invalid/hook", httpsec.ClassNotifications)
	if missing == nil || !strings.Contains(missing.Error(), "was not found") {
		t.Fatalf("err = %v, want \"was not found\"", missing)
	}
	// metadata.google.internal is refused by the guard as a blocked name,
	// without a lookup.
	blocked := ValidateWebhookURL("https://metadata.google.internal/hook", httpsec.ClassNotifications)
	if blocked == nil || blocked.Error() != missing.Error() {
		t.Fatalf("blocked name: err = %v, want the same words as a missing name (%v)", blocked, missing)
	}
	for _, err := range []error{missing, blocked} {
		if strings.Contains(err.Error(), "blocked") {
			t.Errorf("err = %q names the refusal", err)
		}
	}
}
