package totp

import (
	"strings"
	"testing"
)

func TestSetupToken(t *testing.T) {
	a, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateSecret()
	ta, err := SetupToken(a)
	if err != nil {
		t.Fatal(err)
	}
	tb, _ := SetupToken(b)

	if !VerifySetupToken(a, ta) {
		t.Fatal("a secret refuses its own token")
	}
	for name, bad := range map[string]string{
		"empty": "", "of another secret": tb, "the secret itself": a, "cut": ta[:len(ta)-1], "longer": ta + "A",
	} {
		if VerifySetupToken(a, bad) {
			t.Fatalf("token %s accepted", name)
		}
	}
	if strings.Contains(ta, a) {
		t.Fatal("the token contains the secret")
	}
	if _, err := SetupToken(""); err == nil {
		t.Fatal("a token for an empty secret: everybody could compute it")
	}
	if VerifySetupToken("", "x") || VerifySetupToken("not base32!", "x") {
		t.Fatal("a token accepted without a readable secret")
	}
}
