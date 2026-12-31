package retest

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/evidence"
)

const oddPath = "/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/bin/sh"

func TestReadEndpoint(t *testing.T) {
	cases := []struct {
		name, raw, origin, host, path string // origin "" = refused
	}{
		{"plain", "http://a.example.com/x", "http://a.example.com", "a.example.com", "/x"},
		{"no path", "https://a.example.com", "https://a.example.com", "a.example.com", "/"},
		{"case", "HTTPS://A.Example.com:8443/X", "https://a.example.com:8443", "a.example.com", "/X"},
		{"query only", "http://a.example.com?x=1", "http://a.example.com", "a.example.com", "/"},
		{"stray percent in the path", "http://10.0.0.5" + oddPath, "http://10.0.0.5", "10.0.0.5", oddPath},
		{"percent at the end", "http://10.0.0.5/a%", "http://10.0.0.5", "10.0.0.5", "/a%"},
		{"an encoded slash stays encoded", "http://10.0.0.5/a%2Fb", "http://10.0.0.5", "10.0.0.5", "/a%2Fb"},
		{"IPv6", "http://[2001:db8::1]:8080/x", "http://[2001:db8::1]:8080", "2001:db8::1", "/x"},
		{"userinfo is not the host", "http://b.example.net:80@a.example.com/x", "http://a.example.com", "a.example.com", "/x"},
		{"at sign in the path", "http://a.example.com/@b.example.net", "http://a.example.com", "a.example.com", "/@b.example.net"},
		{"at sign after a question mark", "http://a.example.com?@b.example.net/", "http://a.example.com", "a.example.com", "/"},
		{"at sign after a hash", "http://a.example.com#@b.example.net/", "http://a.example.com", "a.example.com", "/"},
		{"trailing dot is kept: another name", "http://a.example.com./x", "http://a.example.com.", "a.example.com.", "/x"},

		{"two at signs", "http://a.example.com@b.example.net@c.example.org/", "", "", ""},
		{"backslash before the at sign", `http://b.example.net\@a.example.com/`, "", "", ""},
		{"backslash after the host", `http://a.example.com\.b.example.net/`, "", "", ""},
		{"backslash as a slash", `http:\\a.example.com/`, "", "", ""},
		{"encoded slash in the host", "http://a.example.com%2fb.example.net/", "", "", ""},
		{"encoded zero in the host", "http://a.example.com%00.b.example.net/", "", "", ""},
		{"stray percent in the host", "http://a%%32.example.com/", "", "", ""},
		{"stray percent in the port", "http://a.example.com:8%%30/", "", "", ""},
		{"line break in the path", "http://a.example.com/x\r\nHost: b", "", "", ""},
		{"zero byte in the path", "http://a.example.com/x\x00", "", "", ""},
		{"tab in the host", "http://a.exa\tmple.com/", "", "", ""},
		{"space in the host", "http://a.example.com b/", "", "", ""},
		{"IPv6 without brackets", "http://2001:db8::1/x", "", "", ""},
		{"IPv6 with a zone", "http://[fe80::1%25eth0]/", "", "", ""},
		{"text after IPv6", "http://[2001:db8::1]b.example.net/", "", "", ""},
		{"a name in brackets", "http://[a.example.com]/", "", "", ""},
		{"port out of range", "http://a.example.com:70000/", "", "", ""},
		{"port with a sign", "http://a.example.com:+80/", "", "", ""},
		{"no host", "http:///x", "", "", ""},
		{"no scheme", "a.example.com:80", "", "", ""},
		{"empty", "", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, ok := ReadEndpoint(c.raw)
			if ok != (c.origin != "") {
				t.Fatalf("ReadEndpoint(%q) ok = %v (%+v)", c.raw, ok, e)
			}
			if ok && (e.Origin() != c.origin || e.Host != c.host || e.Path != c.path) {
				t.Errorf("ReadEndpoint(%q) = %q host %q path %q, want %q %q %q", c.raw, e.Origin(), e.Host, e.Path, c.origin, c.host, c.path)
			}
		})
	}
}

func TestEndpointWithAStrayPercent(t *testing.T) {
	at := "http://10.0.0.5" + oddPath
	items := func(u string) []evidence.Item {
		return []evidence.Item{{Kind: evidence.KindHTTPExchange, HTTP: &evidence.HTTP{
			Request: &evidence.HTTPRequest{Method: "POST", URL: u}, Response: &evidence.HTTPResponse{Status: 404}}}}
	}
	for u, want := range map[string]bool{
		at:                             true,
		"http://10.0.0.5:80" + oddPath: true,
		"https://10.0.0.5" + oddPath:   false,
		"http://10.0.0.5:81" + oddPath: false,
		// The decoded or re-encoded path is another path.
		"http://10.0.0.5/cgi-bin/%2e%2e/%2e%2e/bin/sh":                          false,
		"http://10.0.0.5" + strings.ReplaceAll(oddPath, "%%", "%25%"):           false,
		"http://10.0.0.5" + strings.ToUpper(oddPath[:1]) + "CGI-BIN/%%32%65/sh": false,
	} {
		if got := AnalyzeAttempt(items(u), at).EndpointMatches; got != want {
			t.Errorf("request to %q: matches = %v, want %v", u, got, want)
		}
	}
	if v, ok := DecideByRequests([]RequestResult{{URL: at, Status: 200, Matched: true}}, at, nil); !ok || v.Outcome != OutcomeStillVulnerable {
		t.Errorf("matched again: %+v %v", v, ok)
	}
}

func TestDisplayURLWithAStrayPercentShowsNoValues(t *testing.T) {
	got := DisplayURL("http://user:pw@10.0.0.5/a%%32?token=abcd1234&b=2#frag")
	if got != "http://10.0.0.5/a%%32?b=…&token=…" {
		t.Errorf("DisplayURL = %q", got)
	}
}
