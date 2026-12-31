package validator

import "testing"

// A host stored by a generic name and its address is no scan target by that
// name, whatever addresses are allowed.
func TestValidateTarget_NameWithAddress(t *testing.T) {
	v := NewTargetValidator(WithAllowInternalIPs(true), WithAllowLocalhost(true))
	for _, in := range []string{"ubuntu#10.0.0.6", "localhost#127.0.0.1", "localhost.localdomain#10.0.0.6", "ubuntu#2001:db8::6"} {
		if r := v.ValidateSingleTarget(in); r.IsValid {
			t.Errorf("%q is accepted as a target: %+v", in, r)
		}
	}
}
