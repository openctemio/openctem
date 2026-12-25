package password

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

// The same letters in two Unicode forms: one code point each, or a base letter
// with combining marks.
func TestPasswordInTwoUnicodeForms(t *testing.T) {
	const typed = "Mật khẩu số 2026"
	composed, decomposed := norm.NFC.String(typed), norm.NFD.String(typed)
	if composed == decomposed {
		t.Fatal("the two forms are equal")
	}
	h := New(WithCost(bcrypt.MinCost))
	for name, chosen := range map[string]string{"composed": composed, "decomposed": decomposed} {
		hash, err := h.Hash(chosen)
		if err != nil {
			t.Fatal(err)
		}
		for form, pw := range map[string]string{"composed": composed, "decomposed": decomposed} {
			if err := h.Verify(pw, hash); err != nil {
				t.Errorf("chosen %s, typed %s: %v", name, form, err)
			}
		}
		if err := h.Verify("Mat khau so 2026", hash); !errors.Is(err, ErrPasswordMismatch) {
			t.Errorf("chosen %s: other letters were accepted: %v", name, err)
		}
	}
}

// A password stored before new ones were normalized signs in as typed then.
func TestPasswordStoredInAnotherFormStillVerifies(t *testing.T) {
	typed := norm.NFD.String("Mật khẩu số 2026")
	stored, err := bcrypt.GenerateFromPassword([]byte(typed), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := New().Verify(typed, string(stored)); err != nil {
		t.Fatalf("as typed then: %v", err)
	}
}

// The policy and the 72-byte limit look at the form that is stored.
func TestPasswordLimitsApplyToTheStoredForm(t *testing.T) {
	h := New(WithCost(bcrypt.MinCost), WithPolicy(Policy{MinLength: 12}))

	long := strings.Repeat("ế", 20) + "Zk7qLake" // 68 bytes composed, 128 decomposed
	decomposed := norm.NFD.String(long)
	if len(norm.NFC.String(long)) > MaxBytes || len(decomposed) <= MaxBytes {
		t.Fatal("the example does not straddle the limit")
	}
	if err := h.Validate(decomposed); err != nil {
		t.Fatalf("fits in the stored form: %v", err)
	}
	hash, err := h.Hash(decomposed)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	for name, pw := range map[string]string{"composed": norm.NFC.String(long), "decomposed": decomposed} {
		if err := h.Verify(pw, hash); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Eleven letters are eleven, however many marks they are typed with.
	if err := h.Validate(norm.NFD.String("ếếếếếếếếếếZ")); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("11 letters typed as 31 characters: %v, want too short", err)
	}
}
