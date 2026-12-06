package handler

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// Only the spec's top-level host is set to the request's host. A
// description line that reads "host: ..." stays text (rewriting it made the
// served spec invalid YAML), and a Host header that is not a plain
// host[:port] is never written into the spec.
func TestWithSpecHost(t *testing.T) {
	spec := "swagger: \"2.0\"\n" +
		"host: localhost:8080\n" +
		"info:\n" +
		"  description: |-\n" +
		"    Point the client at your server:\n" +
		"    host: api.example.com\n" +
		"  title: API\n"

	got := withSpecHost(spec, "console.example.com:8443")
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatalf("served spec is not valid YAML: %v\n%s", err, got)
	}
	if doc["host"] != "console.example.com:8443" {
		t.Fatalf("host = %v", doc["host"])
	}
	info, _ := doc["info"].(map[string]any)
	if d, _ := info["description"].(string); d != "Point the client at your server:\nhost: api.example.com" {
		t.Fatalf("description changed: %q", d)
	}

	for _, bad := range []string{"evil.example.com\nx: y", "a b", "example.com/path", ""} {
		if out := withSpecHost(spec, bad); out != spec {
			t.Fatalf("host %q was written into the spec", bad)
		}
	}
	if out := withSpecHost(spec, "[2001:db8::1]:8080"); out == spec {
		t.Fatal("a bracketed IPv6 host was refused")
	}
}
