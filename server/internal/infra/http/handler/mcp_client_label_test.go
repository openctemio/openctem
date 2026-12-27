package handler

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestProposalClientName_ShowsThePublisher(t *testing.T) {
	for _, c := range []struct{ name, id, want string }{
		{"Desk Assistant", "https://assistant.example/client.json", "Desk Assistant (assistant.example)"},
		{"Desk Assistant", "org-client-1", "Desk Assistant"},
		{"", "https://assistant.example/client.json", "AI application (assistant.example)"},
		{"", "", "AI application"},
	} {
		if got := proposalClientName(c.name, c.id); got != c.want {
			t.Errorf("proposalClientName(%q, %q) = %q, want %q", c.name, c.id, got, c.want)
		}
	}
	long := proposalClientName(strings.Repeat("x", 500), "https://assistant.example/client.json")
	if utf8.RuneCountInString(long) > vulnerability.MaxRequestedViaLength || !strings.HasSuffix(long, "(assistant.example)") {
		t.Errorf("a long name hides the publisher: %q", long)
	}
}
