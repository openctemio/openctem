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
