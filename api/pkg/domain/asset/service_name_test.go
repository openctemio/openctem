package asset

import "testing"

func TestSplitServiceName(t *testing.T) {
	for _, c := range []struct {
		in    string
		host  string
		port  int
		proto string
		ok    bool
	}{
		{"example.com.vn:443:tcp", "example.com.vn", 443, "tcp", true},
		{"example.com.vn.:443/tcp", "example.com.vn", 443, "tcp", true},
		{"example.com.vn:443", "example.com.vn", 443, "tcp", true},
		{"203.0.113.5:53:udp", "203.0.113.5", 53, "udp", true},
		{"203.0.113.5:443/tcp", "203.0.113.5", 443, "tcp", true},
		{"[2001:db8::1]:443/tcp", "2001:db8::1", 443, "tcp", true},
		{"[2001:db8::1]:443:tcp", "2001:db8::1", 443, "tcp", true},
		{"[2001:db8::1]:443", "2001:db8::1", 443, "tcp", true},
		{"2001:db8::1:443:tcp", "2001:db8::1", 443, "tcp", true},
		{"2001:db8::1:443", "", 0, "", false},
		{"2001:db8::1", "", 0, "", false},
		{"example.com.vn", "", 0, "", false},
		{"https://example.com.vn:443", "", 0, "", false},
		{"example.com.vn:443/admin", "", 0, "", false},
		{"example.com.vn:70000:tcp", "", 0, "", false},
		{"example.com.vn:0:tcp", "", 0, "", false},
		{"[not-an-ip]:443/tcp", "", 0, "", false},
		{"", "", 0, "", false},
	} {
		h, p, pr, ok := SplitServiceName(c.in)
		if h != c.host || p != c.port || pr != c.proto || ok != c.ok {
			t.Errorf("SplitServiceName(%q) = %q %d %q %v, want %q %d %q %v", c.in, h, p, pr, ok, c.host, c.port, c.proto, c.ok)
		}
	}
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"example.com.vn:443:tcp":          "example.com.vn",
		"example.com.vn:443/tcp":          "example.com.vn",
		"https://Shop.example.com.vn/x":   "shop.example.com.vn",
		"example.com.vn:8443/admin":       "example.com.vn",
		"example.com.vn/path":             "example.com.vn",
		"example.com.vn.":                 "example.com.vn",
		"[2001:db8::1]:443/tcp":           "2001:db8::1",
		"2001:db8::1:443:tcp":             "2001:db8::1",
		"2001:db8::1":                     "2001:db8::1",
		"192.0.2.20":                      "192.0.2.20",
		"192.0.2.20:443:tcp":              "192.0.2.20",
		"[2001:db8::1]":                   "2001:db8::1",
		"203.0.113.0/24":                  "203.0.113.0/24",
		"http://[2001:db8::1]:8080/index": "2001:db8::1",
	} {
		if got := HostOf(in); got != want {
			t.Errorf("HostOf(%q) = %q, want %q", in, got, want)
		}
	}
}
