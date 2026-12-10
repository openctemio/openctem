package validator

import "testing"

// A URL's host follows the bare-name rule: a single label (a container
// service name, a short name a search domain would complete) is refused in
// every form, so the platform never looks it up.
func TestValidateSingleTarget_URLHostFollowsNameRule(t *testing.T) {
	v := NewTargetValidator(WithAllowInternalIPs(false), WithAllowLocalhost(false))
	cases := []struct {
		target string
		valid  bool
	}{
		{"https://postgres", false},
		{"https://redis:6379", false},
		{"http://api:8080", false},
		{"https://x", false},
		{"https://x/", false},
		{"https://postgres./", false},
		{"https://db_1.example.com/", false},       // underscore
		{"https://pöstgres.example.com/", false},   // non-ASCII: type punycode
		{"https://2130706433/", false},             // inet_aton form of 127.0.0.1
		{"https://0x7f000001/", false},             // hex form
		{"https://[fe80::1%25eth0]/", false},       // zoned link-local
		{"https://[::ffff:127.0.0.1]/", false},     // mapped loopback
		{"https://[::ffff:10.0.0.1]:8443/", false}, // mapped private
		{"https://xn--pstgres-n4a.example.com/", true},
		{"https://db.example.com:5432/", true},
		{"https://example.com", true},
		{"postgres", false},
		{"redis:6379", false},
	}
	for _, c := range cases {
		if got := v.ValidateSingleTarget(c.target); got.IsValid != c.valid {
			t.Errorf("%q: valid=%v (%s), want %v", c.target, got.IsValid, got.Error, c.valid)
		}
	}
}
