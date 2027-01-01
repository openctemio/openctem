package outboundproxy

import (
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
)

// A saved value that this server cannot use is reported, with the same
// decision as the one that holds the traffic.
func TestCheckStored(t *testing.T) {
	cipher := func(b byte) crypto.Encryptor {
		key := make([]byte, 32)
		key[0] = b
		c, err := crypto.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	sealed, err := cipher(1).EncryptString(`{"p1":"secret"}`)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := json.Marshal(stored{Mode: ModeConsole, Default: "p1",
		Proxies:              []storedProxy{{ID: "p1", URL: "http://proxy.example.com:3128", Username: "u"}},
		CredentialsEncrypted: sealed})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		raw  string
		enc  crypto.Encryptor
		want string
	}{
		"right key":          {string(saved), cipher(1), StateOK},
		"another key":        {string(saved), cipher(2), StatePasswordsUnreadable},
		"no key":             {string(saved), nil, StatePasswordsUnreadable},
		"does not decode":    {`{"mode":7}`, cipher(1), StateInvalid},
		"unknown mode":       {`{"mode":"later"}`, cipher(1), StateInvalid},
		"server environment": {`{"mode":"environment"}`, nil, StateOK},
	} {
		if got := CheckStored([]byte(tc.raw), tc.enc); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
