package mcpoauth

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The cases are shared with the register form of the web console, which says
// the same while a person types (web/src/features/mcp-oauth).
func TestValidateRedirectURI(t *testing.T) {
	raw, err := os.ReadFile("testdata/return_addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct{ Accepted, Refused []string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Accepted) < 10 || len(cases.Refused) < 20 {
		t.Fatalf("%d accepted and %d refused cases", len(cases.Accepted), len(cases.Refused))
	}
	for _, ok := range cases.Accepted {
		if err := ValidateRedirectURI(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range append(cases.Refused, "https://app.example/"+strings.Repeat("a", maxRedirectURILen)) {
		if err := ValidateRedirectURI(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMatchRedirectURI(t *testing.T) {
	reg := []string{"https://app.example/cb", "http://127.0.0.1:3000/cb", "http://localhost/callback?mode=x"}
	for _, ok := range []string{
		"https://app.example/cb",
		"http://127.0.0.1:3000/cb",
		"http://127.0.0.1:51234/cb", // loopback: any port
		"http://127.0.0.1/cb",
		"http://localhost:9999/callback?mode=x",
	} {
		if !MatchRedirectURI(reg, ok) {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{
		"https://app.example/cb/",        // exact string match
		"https://APP.example/cb",         // no normalization
		"https://app.example/cb?x=1",     // query added
		"https://app.example:443/cb",     // port spelled out
		"https://app.example.evil/cb",    // suffix
		"https://app.example:8443/cb",    // https never gets the port exception
		"http://127.0.0.1:3000/cb/x",     // path differs
		"http://localhost:3000/cb",       // host spelling differs from 127.0.0.1
		"http://[::1]:3000/cb",           // ditto
		"http://127.0.0.1:0/cb",          // invalid port
		"http://127.0.0.1:99999/cb",      // invalid port
		"http://127.0.0.1:3000/cb#x",     // fragment
		"http://user@127.0.0.1:3000/cb",  // user info
		"http://localhost:9999/callback", // query missing
		"",
	} {
		if MatchRedirectURI(reg, bad) {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestIsLoopbackOnly(t *testing.T) {
	if !IsLoopbackOnly([]string{"http://127.0.0.1/cb", "http://localhost:3/cb"}) {
		t.Error("loopback-only client not detected")
	}
	if IsLoopbackOnly([]string{"http://127.0.0.1/cb", "https://app.example/cb"}) || IsLoopbackOnly(nil) {
		t.Error("client with an https redirect flagged loopback-only")
	}
}
