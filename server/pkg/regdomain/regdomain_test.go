package regdomain

import "testing"

func TestOf(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":         "example.com",
		"a.b.Example.com.":    "example.com",
		"shop.example.co.uk":  "example.co.uk",
		"co.uk":               "",
		"com":                 "",
		"localhost":           "",
		"":                    "",
		"me.github.io":        "github.io",
		"github.io":           "github.io",
		"db.corp.internal":    "corp.internal",
		"x.azurewebsites.net": "azurewebsites.net",
	} {
		if got := Of(in); got != want {
			t.Errorf("Of(%q) = %q, want %q", in, got, want)
		}
	}
}

// Only a name directly below a registry's suffix is registered there; an
// internal zone never is, whatever it is called.
func TestAtRegistry(t *testing.T) {
	for in, want := range map[string]bool{
		"example.com": true, "example.co.uk": true, "github.io": true,
		"www.example.com": false, "me.github.io": false, "co.uk": false, "com": false, "": false,
		"corp.internal": false, "corp.lan": false, "ad.corp": false, "printer.home": false, "localhost": false,
	} {
		if got := AtRegistry(in); got != want {
			t.Errorf("AtRegistry(%q) = %v", in, got)
		}
	}
}
