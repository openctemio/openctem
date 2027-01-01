package httpsec

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// reachedDirectly says whether the reach-directly list of r covers hostport.
func reachedDirectly(t *testing.T, r *Routes, hostport string) bool {
	t.Helper()
	p, err := r.noProxy(&url.URL{Scheme: schemeHTTPS, Host: hostport})
	if err != nil {
		t.Fatal(err)
	}
	return p == nil
}

// The server's usual NO_PROXY is read the way other tools read it: what is
// understood applies, the rest is skipped with a warning, and nothing in it
// stops the start. The product's own variable stays strict.
func TestEnvNoProxyEntries(t *testing.T) {
	cases := []struct {
		entry   string
		direct  []string // reached directly from NO_PROXY
		proxied []string // still through the proxy
		warned  bool     // NO_PROXY gives a warning
		strict  bool     // the product's own variable refuses it
	}{
		{entry: "git.corp.test", direct: []string{"git.corp.test:443", "a.git.corp.test:443"}, proxied: []string{"corp.test:443"}},
		{entry: ".corp.test", direct: []string{"git.corp.test:443"}, proxied: []string{"corp.test:443"}},
		{entry: "*.corp.test", direct: []string{"git.corp.test:443"}, proxied: []string{"corp.test:443"}},
		{entry: "192.0.2.7", direct: []string{"192.0.2.7:443"}, proxied: []string{"192.0.2.8:443"}},
		{entry: "198.51.100.0/24", direct: []string{"198.51.100.9:443"}, proxied: []string{"198.51.101.9:443"}},
		{entry: "*", direct: []string{"anything.corp.test:443", "192.0.2.7:443"}, warned: true, strict: true},
		{entry: "10.*", direct: []string{"10.200.3.4:443"}, proxied: []string{"11.0.0.1:443"}, strict: true},
		{entry: "192.168.*", direct: []string{"192.168.9.9:443"}, proxied: []string{"192.169.0.1:443"}, strict: true},
		{entry: "192.168.1.*", direct: []string{"192.168.1.9:443"}, proxied: []string{"192.168.2.9:443"}, strict: true},
		{entry: "git.corp.test:8443", direct: []string{"git.corp.test:8443"}, proxied: []string{"git.corp.test:443"}, strict: true},
		{entry: "[fd00::7]:443", direct: []string{"[fd00::7]:443"}, proxied: []string{"[fd00::7]:8443"}, strict: true},
		{entry: "my_host", direct: []string{"my_host:443"}, proxied: []string{"myhost:443"}, strict: true},
		{entry: "<local>", proxied: []string{"intranet:443"}, warned: true, strict: true},
		{entry: "10.0.0.1-10.0.0.9", proxied: []string{"10.0.0.5:443"}, warned: true},
		{entry: "http://git.corp.test", proxied: []string{"git.corp.test:443"}, warned: true, strict: true},
		{entry: "300.*", proxied: []string{"30.0.0.1:443"}, warned: true, strict: true},
		{entry: "git.corp.test:99999", proxied: []string{"git.corp.test:443"}, warned: true, strict: true},
	}
	for _, tc := range cases {
		t.Run(tc.entry, func(t *testing.T) {
			for _, key := range []string{"NO_PROXY", "no_proxy"} {
				r, warnings, err := EnvRoutesFrom(envOf(map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", key: "keep.corp.test," + tc.entry}))
				if err != nil {
					t.Fatalf("%s stopped the start: %v", key, err)
				}
				if !reachedDirectly(t, r, "keep.corp.test:443") {
					t.Fatal("the entry beside it was lost")
				}
				for _, h := range tc.direct {
					if !reachedDirectly(t, r, h) {
						t.Errorf("%s: %s must be reached directly", key, h)
					}
				}
				for _, h := range tc.proxied {
					if reachedDirectly(t, r, h) {
						t.Errorf("%s: %s must go through the proxy", key, h)
					}
				}
				if (len(warnings) == 1) != tc.warned {
					t.Fatalf("%s: warnings %+v, want one: %v", key, warnings, tc.warned)
				}
				if tc.warned && (warnings[0].Variable != key || warnings[0].Entry != tc.entry || warnings[0].Reason == "") {
					t.Fatalf("warning %+v", warnings[0])
				}
			}
			_, warnings, err := EnvRoutesFrom(envOf(map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", EnvEgressNoProxy: tc.entry}))
			if (err != nil) != tc.strict {
				t.Fatalf("%s: error %v, want refused: %v", EnvEgressNoProxy, err, tc.strict)
			}
			if len(warnings) != 0 {
				t.Fatalf("%s gives no warnings: %+v", EnvEgressNoProxy, warnings)
			}
		})
	}
}

func TestEnvNoProxyLimitAndSecrets(t *testing.T) {
	entries := make([]string, 0, MaxRouteListEntries+2)
	for i := range MaxRouteListEntries + 2 {
		entries = append(entries, fmt.Sprintf("h%d.corp.test", i))
	}
	long := strings.Join(entries, ",")
	r, warnings, err := EnvRoutesFrom(envOf(map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", "NO_PROXY": long}))
	if err != nil || len(warnings) != 2 {
		t.Fatalf("over the limit: %v %+v", err, warnings)
	}
	if !reachedDirectly(t, r, "h0.corp.test:443") || reachedDirectly(t, r, entries[MaxRouteListEntries]+":443") {
		t.Fatal("the first 100 entries apply, the rest are skipped")
	}
	if _, _, err := EnvRoutesFrom(envOf(map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", EnvEgressNoProxy: long})); err == nil {
		t.Fatal("the product's own list keeps its limit")
	}
	_, warnings, err = EnvRoutesFrom(envOf(map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", "NO_PROXY": "user:topsecret@git.corp.test"}))
	if err != nil || len(warnings) != 1 || warnings[0].Entry != "(hidden)" || strings.Contains(fmt.Sprintf("%+v", warnings), "topsecret") {
		t.Fatalf("an entry holding a sign-in: %v %+v", err, warnings)
	}
	// No proxy: NO_PROXY means nothing, so nothing is said about it.
	if _, warnings, err := EnvRoutesFrom(envOf(map[string]string{"NO_PROXY": "<local>"})); err != nil || len(warnings) != 0 {
		t.Fatalf("no proxy: %v %+v", err, warnings)
	}
}

// HTTPS_PROXY without a scheme is read as other tools read it; one that still
// makes no sense keeps stopping the start, without repeating the password.
func TestEnvHTTPSProxyWithoutScheme(t *testing.T) {
	for _, key := range []string{"HTTPS_PROXY", "https_proxy"} {
		for value, want := range map[string]string{
			"10.0.0.1:3128":                 "http://10.0.0.1:3128",
			"proxy.example.com:3128":        "http://proxy.example.com:3128",
			"u:topsecret@proxy.corp.test:8": "http://proxy.corp.test:8",
		} {
			r, _, err := EnvRoutesFrom(envOf(map[string]string{key: value}))
			if err != nil {
				t.Fatalf("%s=%s: %v", key, want, err)
			}
			if got := r.routeFor(ClassAI).display; got != want {
				t.Fatalf("%s routed to %q, want %q", key, got, want)
			}
		}
		for _, bad := range []string{"ftp://u:topsecret@proxy.example.com", "u:topsecret@proxy.example.com:3128/x", "u:topsecret@:bad port"} {
			_, _, err := EnvRoutesFrom(envOf(map[string]string{key: bad}))
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("%s: a value that makes no sense must stop the start, got %v", key, err)
			}
			if strings.Contains(err.Error(), "topsecret") {
				t.Fatalf("the refusal repeats the password: %v", err)
			}
		}
	}
	if _, _, err := EnvRoutesFrom(envOf(map[string]string{EnvEgressProxy: "proxy.example.com:3128"})); err == nil {
		t.Fatal("the product's own variable stays strict")
	}
}
