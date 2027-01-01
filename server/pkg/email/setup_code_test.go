package email

import (
	"strings"
	"testing"
)

// A subject is shown on locked screens and kept in mail logs: the code is in
// the body only.
func TestSetupCodeMail_CodeOnlyInTheBody(t *testing.T) {
	e := NewTemplateEngine()
	for _, locale := range []string{LocaleEN, LocaleVI} {
		subject, body, err := e.Render(TemplateSetupCode, SetupCodeData{Organization: "Org", Code: "482913", AppName: "App", Lang: Lang{Locale: locale}})
		if err != nil {
			t.Fatal(err)
		}
		if subject == "" || strings.Contains(subject, "482913") {
			t.Errorf("%s: subject %q", locale, subject)
		}
		if !strings.Contains(body, "482913") {
			t.Errorf("%s: the body does not carry the code", locale)
		}
	}
}
