package aianalysis

import "testing"

// docs/specs/ai-explain-finding.md, R1 and R2: a quote counts only when the
// field holds it, whole words, and what is shown is the field's own text.
func TestFindQuote(t *testing.T) {
	cases := []struct {
		name, value, quote, want string
	}{
		{"found", "The service accepts TLS 1.0 and 1.1.", "accepts TLS 1.0", "accepts TLS 1.0"},
		{"the whole value", "critical", "critical", "critical"},
		{"white space counts as one space", "accepts\n\t TLS   1.0", "accepts TLS 1.0", "accepts\n\t TLS   1.0"},
		{"white space around the quote", "accepts TLS 1.0", "  accepts TLS ", "accepts TLS"},
		{"a later whole match after a partial one", "v1.10 then v1.1 here", "v1.1", "v1.1"},
		{"text that is not Latin", "Máy chủ chấp nhận TLS 1.0", "chấp nhận TLS 1.0", "chấp nhận TLS 1.0"},
		{"a placeholder", "Outdated TLS on db01.DOMAIN_K3F9QA today", "DOMAIN_K3F9QA today", ""},
		{"a whole placeholder", "Outdated TLS on HOST_7QK2M4 today", "HOST_7QK2M4", "HOST_7QK2M4"},
		{"punctuation at its end", "It is exposed. Fix it.", "It is exposed.", "It is exposed."},
		{"in quotation marks", `header "Server: demo" sent`, "Server: demo", "Server: demo"},

		{"not in the value", "accepts TLS 1.0", "accepts SSLv3", ""},
		{"another case", "accepts TLS 1.0", "Accepts tls 1.0", ""},
		{"part of a word", "unsafe default", "safe default", ""},
		{"the end of a number", "score 10.0", "0.0", ""},
		{"the start of a number", "score 10.0", "10", ""},
		{"part of a version", "TLS 1.0", "1", ""},
		{"part of an identifier", "see CVE-2024-1234", "CVE-2024", ""},
		{"part of a host name", "on example.com.vn", "example.com", ""},
		{"words left out", "is not vulnerable to it", "is vulnerable to it", ""},
		{"empty", "accepts TLS 1.0", "", ""},
		{"only white space", "accepts TLS 1.0", " \n", ""},
		{"only punctuation", "accepts TLS 1.0.", ".", ""},
		{"empty value", "", "x", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			start, end, ok := FindQuote(c.value, c.quote)
			if ok != (c.want != "") {
				t.Fatalf("FindQuote(%q, %q) found = %v, want %v", c.value, c.quote, ok, c.want != "")
			}
			if ok && c.value[start:end] != c.want {
				t.Fatalf("FindQuote(%q, %q) = %q, want %q", c.value, c.quote, c.value[start:end], c.want)
			}
		})
	}
}
