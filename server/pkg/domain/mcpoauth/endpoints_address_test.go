package mcpoauth_test

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	addrShared = "https://openctem.example/api/v1/mcp"
	orgKey     = "0f8b7c1a-2d3e-4f50-9a6b-7c8d9e0f1a2b"
	addrOwn    = addrShared + "/o/" + orgKey
)

// The MCP endpoint has one shared address and one address per organization.
// Each has one spelling (scheme, host and one trailing slash aside, as the
// shared address always had).
func TestParseResource(t *testing.T) {
	e, err := mcpoauth.NewEndpoints("https://openctem.example")
	if err != nil {
		t.Fatal(err)
	}
	id := shared.MustIDFromString(orgKey)
	if got := e.ResourceFor(id); got != addrOwn {
		t.Errorf("ResourceFor = %q", got)
	}
	if got, want := e.MetadataFor(id), "https://openctem.example/.well-known/oauth-protected-resource/api/v1/mcp/o/"+orgKey; got != want {
		t.Errorf("MetadataFor = %q", got)
	}
	for _, raw := range []string{addrShared, addrShared + "/", "HTTPS://OpenCTEM.example/api/v1/mcp"} {
		if tenant, ok := e.ParseResource(raw); !ok || tenant != nil {
			t.Errorf("shared %q: %v %v", raw, tenant, ok)
		}
	}
	for _, raw := range []string{addrOwn, addrOwn + "/", "https://OPENCTEM.EXAMPLE/api/v1/mcp/o/" + orgKey} {
		if tenant, ok := e.ParseResource(raw); !ok || tenant == nil || tenant.String() != orgKey {
			t.Errorf("own %q: %v %v", raw, tenant, ok)
		}
	}
	for name, raw := range map[string]string{
		"empty":             "",
		"other host":        "https://evil.example/api/v1/mcp/o/" + orgKey,
		"other scheme":      "http://openctem.example/api/v1/mcp/o/" + orgKey,
		"port":              "https://openctem.example:8443/api/v1/mcp/o/" + orgKey,
		"default port":      "https://openctem.example:443/api/v1/mcp/o/" + orgKey,
		"encoded slash":     addrShared + "/o%2f" + orgKey,
		"encoded letter":    addrShared + "/%6f/" + orgKey,
		"uppercase key":     addrShared + "/o/" + strings.ToUpper(orgKey),
		"uppercase path":    "https://openctem.example/api/v1/MCP/o/" + orgKey,
		"double slash":      addrShared + "//o/" + orgKey,
		"two trailing":      addrOwn + "//",
		"dot segment":       addrShared + "/o/x/../" + orgKey,
		"query":             addrOwn + "?a=1",
		"empty query":       addrOwn + "?",
		"fragment":          addrOwn + "#x",
		"empty fragment":    addrOwn + "#",
		"user info":         "https://a@openctem.example/api/v1/mcp/o/" + orgKey,
		"no key":            addrShared + "/o/",
		"o only":            addrShared + "/o",
		"short key":         addrShared + "/o/0f8b7c1a",
		"braces":            addrShared + "/o/{" + orgKey + "}",
		"urn":               addrShared + "/o/urn:uuid:" + orgKey,
		"no dashes":         addrShared + "/o/" + strings.ReplaceAll(orgKey, "-", ""),
		"below the address": addrOwn + "/tools",
		"other path":        "https://openctem.example/api/v1/mcp-access/o/" + orgKey,
		"relative":          "/api/v1/mcp/o/" + orgKey,
		"space after":       addrOwn + " ",
	} {
		if tenant, ok := e.ParseResource(raw); ok {
			t.Errorf("%s %q accepted as %v", name, raw, tenant)
		}
	}
}

// Whatever is accepted is one of the two canonical addresses, up to the case
// of scheme and host and one trailing slash.
func FuzzParseResource(f *testing.F) {
	for _, s := range []string{addrShared, addrOwn, addrOwn + "/", addrShared + "/o%2f" + orgKey, addrShared + "//o/" + orgKey, addrOwn + "?"} {
		f.Add(s)
	}
	e, err := mcpoauth.NewEndpoints("https://openctem.example")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tenant, ok := e.ParseResource(raw)
		if !ok {
			return
		}
		want := addrShared
		if tenant != nil {
			want = addrShared + "/o/" + tenant.String()
		}
		got := strings.TrimSuffix(raw, "/")
		if len(got) != len(want) || !strings.EqualFold(got[:len("https://openctem.example")], "https://openctem.example") ||
			got[len("https://openctem.example"):] != want[len("https://openctem.example"):] {
			t.Errorf("accepted %q as %q", raw, want)
		}
	})
}
