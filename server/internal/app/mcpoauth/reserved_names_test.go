package mcpoauth

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

func TestReservedClientName(t *testing.T) {
	for name, want := range map[string]bool{
		"OpenCTEM":                     true,
		"openctem assistant":           true,
		"Open CTEM":                    true,
		" Open-CTEM: Support":          true,
		"\u041epenCTEM":                true, // Cyrillic O
		"0penCTEM":                     true,
		"\uff2f\uff50\uff45\uff4eCTEM": true, // full width
		"Desk Assistant":               false,
		"Assistant for OpenCTEM":       false,
		"Open Tools":                   false,
		"":                             false,
	} {
		if got := reservedClientName(name); got != want {
			t.Errorf("reservedClientName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestNameRefused(t *testing.T) {
	s := &Service{trustedHosts: []string{"trusted.example"}}
	for _, c := range []struct {
		name string
		c    mcpoauth.Client
		want bool
	}{
		{"self-registered", mcpoauth.Client{Kind: mcpoauth.ClientKindDynamic, Name: "OpenCTEM", ClientID: "dyn-1"}, true},
		{"published elsewhere", mcpoauth.Client{Kind: mcpoauth.ClientKindMetadataDocument, Name: "OpenCTEM", ClientID: "https://other.example/c.json"}, true},
		{"published by a trusted host", mcpoauth.Client{Kind: mcpoauth.ClientKindMetadataDocument, Name: "OpenCTEM", ClientID: "https://trusted.example/c.json"}, false},
		{"registered by the organization", mcpoauth.Client{Kind: mcpoauth.ClientKindOrganization, Name: "OpenCTEM bot", ClientID: "org-1"}, false},
		{"another name", mcpoauth.Client{Kind: mcpoauth.ClientKindDynamic, Name: "Desk Assistant", ClientID: "dyn-2"}, false},
	} {
		if got := s.nameRefused(&c.c); got != c.want {
			t.Errorf("%s: refused = %v, want %v", c.name, got, c.want)
		}
	}
}

// Letters that show as blank space neither hide the product's name from the
// check nor stay in the name a person reads.
func TestBlankLettersInNames(t *testing.T) {
	for _, blank := range []string{"\u3164", "\u115f", "\u1160", "\uffa0", "\u034f", "\u2800", "\ufe0f"} {
		if !reservedClientName(blank + "Open" + blank + "CTEM Support") {
			t.Errorf("%+q hides the product name", blank)
		}
		if got := cleanClientName(blank + "Desk" + blank + " Assistant"); got != "Desk Assistant" {
			t.Errorf("%+q stays in the shown name: %+q", blank, got)
		}
	}
	if got := cleanClientName("Tr\u1ee3 l\u00fd \u754c \ud55c"); got != "Tr\u1ee3 l\u00fd \u754c \ud55c" {
		t.Errorf("ordinary letters changed: %+q", got)
	}
}
