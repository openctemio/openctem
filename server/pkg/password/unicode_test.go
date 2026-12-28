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

// A space or line break at the end is part of the password: it is stored and
// compared as sent, never cut off. The forms leave out a line break and warn
// about a space.
func TestPasswordOuterSpaceCounts(t *testing.T) {
	h := New(WithCost(bcrypt.MinCost))
	for _, end := range []string{" ", "\n", "\r\n"} {
		hash, err := h.Hash("Mat-khau_2026" + end)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Verify("Mat-khau_2026"+end, hash); err != nil {
			t.Errorf("ends with %q, typed the same: %v", end, err)
		}
		if err := h.Verify("Mat-khau_2026", hash); !errors.Is(err, ErrPasswordMismatch) {
			t.Errorf("ends with %q, typed without: %v, want a mismatch", end, err)
		}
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

// The work depends only on what was typed: not on a match, and not on which
// form matched. The sign-in of an unknown address verifies against a dummy
// hash through the same method.
func TestVerifyDoesTheSameWork(t *testing.T) {
	calls := 0
	compareHash = func(hash, pw []byte) error {
		calls++
		return bcrypt.CompareHashAndPassword(hash, pw)
	}
	t.Cleanup(func() { compareHash = bcrypt.CompareHashAndPassword })

	h := New(WithCost(bcrypt.MinCost))
	decomposed := norm.NFD.String("Mật khẩu số 2026")
	asTypedThen, err := bcrypt.GenerateFromPassword([]byte(decomposed), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := h.Hash(decomposed)
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.Hash("another password")
	if err != nil {
		t.Fatal(err)
	}
	for typed, want := range map[string]int{decomposed: 2, norm.NFC.String(decomposed): 1, "plain-ascii-2026": 1} {
		for name, hash := range map[string]string{"older hash": string(asTypedThen), "new hash": normalized, "no match": other} {
			calls = 0
			_ = h.Verify(typed, hash)
			if calls != want {
				t.Errorf("%q against %s: %d comparisons, want %d", typed, name, calls, want)
			}
		}
	}
}
