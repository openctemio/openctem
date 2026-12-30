package mcpoauth

import "testing"

func TestPlainlyInternal(t *testing.T) {
	for host, want := range map[string]bool{
		"10.0.0.5": true, "172.16.4.1": true, "192.168.1.9": true, "127.0.0.1": true, "169.254.1.1": true,
		"::1": true, "[fd00::5]": true, "fe80::1%eth0": true, "::ffff:10.0.0.5": true,
		"localhost": true, "ctem": true, "CTEM.Example.Internal": true, "ctem.example.internal.": true,
		"ctem.local": true, "ctem.lan": true, "ctem.home.arpa": true, "host.localdomain": true,

		"ctem.example.com": false, "203.0.113.7": false, "172.32.0.1": false, "2001:db8::1": false,
		"internal.example.com": false, "notlocal.example": false, "mylan.example.org": false, "": false,
	} {
		if got := PlainlyInternal(host); got != want {
			t.Errorf("PlainlyInternal(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestDescribeInstallation(t *testing.T) {
	for in, want := range map[string]Installation{
		"":                               {},
		"ctem.example.com":               {},
		"https://CTEM.example.com/":      {Address: "https://ctem.example.com", SignIn: true},
		"https://ctem.example.com:8443":  {Address: "https://ctem.example.com:8443", SignIn: true},
		"https://10.0.0.5":               {Address: "https://10.0.0.5", Internal: true, SignIn: true},
		"https://[fd00::5]:8443":         {Address: "https://[fd00::5]:8443", Internal: true, SignIn: true},
		"http://localhost:3000":          {Address: "http://localhost:3000", Internal: true, SignIn: true},
		"http://ctem.example.internal":   {Address: "http://ctem.example.internal", Internal: true},
		"https://u:p@ctem.example.com/a": {Address: "https://ctem.example.com"},
		// Only the origin leaves: no user info, path or query, and no IPv6 zone,
		// which names a network interface of the server.
		"http://u:p@ctem.example.internal/a?b=c": {Address: "http://ctem.example.internal", Internal: true},
		"https://[fe80::1%25eth0]:8443":          {Address: "https://[fe80::1]:8443", Internal: true},
		"http://[fe80::1%25eth0]":                {Address: "http://[fe80::1]", Internal: true},
	} {
		if got := DescribeInstallation(in); got != want {
			t.Errorf("DescribeInstallation(%q) = %+v, want %+v", in, got, want)
		}
	}
}
