package assetdiscovery

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Discovery notices name asset types in words and group counts: never
// "ip_address", "A IP address" or "2000 new assets".
func TestDescribe_PlainWords(t *testing.T) {
	one := []assetRef{{name: "the address", typ: "ip_address", exposure: "public"}}
	_, body := describe(one, 1, 0, 0, "")
	if !strings.HasPrefix(body, "An IP address was discovered") {
		t.Errorf("one: %q", body)
	}
	svc := []assetRef{{name: "the service", typ: "http_service", exposure: "public"}}
	if _, body := describe(svc, 1, 0, 0, ""); !strings.HasPrefix(body, "An HTTP service was discovered") {
		t.Errorf("service: %q", body)
	}
	host := []assetRef{{name: "the host", typ: "host", exposure: "public"}}
	if _, body := describe(host, 1, 0, 0, ""); !strings.HasPrefix(body, "A host was discovered") {
		t.Errorf("host: %q", body)
	}

	many := []assetRef{{name: "first", typ: "domain"}, {name: "second", typ: "domain"}}
	title, body := describe(many, 2500, 1, 0, "")
	if title != "2,500 assets newly exposed to the internet" {
		t.Errorf("title %q", title)
	}
	if !strings.Contains(body, "2,499 new and 1 existing asset is now reachable") || !strings.Contains(body, "and 2,498 more") {
		t.Errorf("body %q", body)
	}
	for _, s := range []string{title, body} {
		if p := notifymsg.RawTextProblems(s); len(p) != 0 {
			t.Errorf("raw %q in %q", p, s)
		}
	}
}
