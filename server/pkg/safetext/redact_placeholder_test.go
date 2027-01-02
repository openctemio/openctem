package safetext

import (
	"strings"
	"testing"
)

// A value that evidence or pentest text masking hid stays askable: the redactor
// keeps its placeholder whole and still hides what stands beside it.
func TestRedactSecrets_KeepsEvidencePlaceholders(t *testing.T) {
	kept := []string{
		"GET /a?token=«secret:token__abcde#1» HTTP/1.1",
		"Authorization: Bearer «secret:authorization__abcde#2»",
		"Cookie: session=«secret:cookie__abcde#1»",
		`{"password":"«secret:password__abcde#1»"}`,
		"password: «secret:password__abcde#12»",
	}
	for _, s := range kept {
		if got := RedactSecrets(s); got != s {
			t.Errorf("RedactSecrets(%q) = %q, want it unchanged", s, got)
		}
	}
	beside := []string{
		"password=«secret:password__abcde#1»hunter2hunter2",
		"password=hunter2hunter2«secret:password__abcde#1»",
		"«secret:token__abcde#1» and password: correcthorse42 end",
	}
	for _, s := range beside {
		got := RedactSecrets(s)
		if strings.Contains(got, "hunter2") || strings.Contains(got, "correcthorse") || len(evidencePlaceholder.FindAllString(got, -1)) != 1 {
			t.Errorf("RedactSecrets(%q) = %q, want the value hidden and the placeholder kept", s, got)
		}
	}
}
