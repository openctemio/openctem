package assettech

import (
	"strings"
	"testing"
)

func TestSoftwareName(t *testing.T) {
	cases := []struct {
		name, source, evidence, product, version, want string
	}{
		{"probe colon form", "technology", "PHP:7.4.33", "PHP", "7.4.33", "PHP"},
		{"probe space form", "technology", "Yoast SEO 28.7", "yoast seo", "28.7", "Yoast SEO"},
		{"tool name kept over catalog alias", "technology", "Microsoft Exchange", "Exchange Server", "", "Microsoft Exchange"},
		// A digit in the name that is not the link's version stays.
		{"name ending in a number", "technology", "Contact Form 7", "contact form 7", "5.8", "Contact Form 7"},
		{"version only removed when it is the link's", "technology", "Foo 2", "foo", "2.0", "Foo 2"},
		{"service banner uses the product", "service", "nginx/1.18.0 (Ubuntu)", "nginx", "1.18.0", "nginx"},
		{"empty evidence falls back to the product", "technology", "  ", "PHP", "8.1", "PHP"},
		{"spaces collapsed", "service", "", "  Apache   HTTP  Server ", "2.4", "Apache HTTP Server"},
		{"control characters refused", "service", "", "bad\x00name", "1", ""},
		{"too long refused", "service", "", strings.Repeat("a", MaxNameLen+1), "1", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SoftwareName(c.source, c.evidence, c.product, c.version); got != c.want {
				t.Fatalf("SoftwareName(%q, %q, %q, %q) = %q, want %q", c.source, c.evidence, c.product, c.version, got, c.want)
			}
		})
	}
}

func TestSoftwareSourceAndCleanSource(t *testing.T) {
	if got := SoftwareSource("service"); got != "software:service" {
		t.Fatalf("SoftwareSource = %q", got)
	}
	if got := SoftwareSource("x\ny" + strings.Repeat("z", 200)); len(got) > MaxSourceLen || strings.ContainsAny(got, "\n") {
		t.Fatalf("SoftwareSource not bounded: %q", got)
	}
	if got := CleanSource("httpx\r\n"); got != "httpx" {
		t.Fatalf("CleanSource = %q", got)
	}
}
