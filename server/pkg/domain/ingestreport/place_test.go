package ingestreport

import "testing"

func TestPlaceCovered(t *testing.T) {
	l := func(v ...string) []string { return v }
	url := FindingPlace{Location: "https://app.example.com/admin", Asset: "app.example.com", Port: 443}
	alt := FindingPlace{Location: "https://app.example.com:8443/admin", Asset: "app.example.com", Port: 8443}
	host := FindingPlace{Asset: "10.0.0.5", Port: 22}
	cases := []struct {
		name                       string
		place                      FindingPlace
		earlier, covered, excluded []string
		want                       bool
	}{
		{"the same origin", url, l("https://app.example.com"), l("https://app.example.com"), nil, true},
		{"the default port written out", url, l("https://app.example.com"), l("https://APP.example.com:443/"), nil, true},
		{"another port of the host", url, l("https://app.example.com", "https://app.example.com:8443"), l("https://app.example.com:8443"), nil, false},
		{"the port of the finding only", alt, l("https://app.example.com", "https://app.example.com:8443"), l("https://app.example.com:8443"), nil, true},
		{"another scheme", url, l("https://app.example.com"), l("http://app.example.com"), nil, false},
		{"another path", url, l("https://app.example.com/a"), l("https://app.example.com/b"), nil, false},
		{"a bare host, then its origin", url, l("app.example.com"), l("https://app.example.com"), nil, true},
		{"a bare host, then another origin of it", url, l("app.example.com"), l("https://app.example.com:8443"), nil, false},
		{"an origin, then the bare host", url, l("https://app.example.com"), l("app.example.com"), nil, false},
		{"found through host and origin, only the host again", alt, l("app.example.com", "https://app.example.com:8443"), l("app.example.com"), nil, false},
		{"a name under a domain target", url, l("example.com"), l("example.com"), nil, true},
		{"a look-alike host is another host", url, l("app.example.com"), l("badapp.example.com"), nil, false},
		{"found through a redirect: every earlier target", url, l("a.test", "b.test"), l("a.test"), nil, false},
		{"found through a redirect: all of them again", url, l("a.test", "b.test"), l("b.test", "a.test"), nil, true},
		{"the same range", host, l("10.0.0.0/24"), l("10.0.0.0/24"), nil, true},
		{"a smaller range with the address", host, l("10.0.0.0/24"), l("10.0.0.0/28"), nil, true},
		{"a smaller range without it", host, l("10.0.0.0/24"), l("10.0.0.128/25"), nil, false},
		{"the address of the range", host, l("10.0.0.0/24"), l("10.0.0.5"), nil, true},
		{"the address was excluded", host, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.4-10.0.0.9"), false},
		{"another address was excluded", host, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.9"), true},
		{"an unreadable exclusion", host, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.x-y"), false},
		{"the name was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("app.example.com"), false},
		{"a parent name was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("Example.com."), false},
		{"a name under it was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("x.app.example.com"), true},
		{"a look-alike name was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("ample.com"), true},
		{"a name found through a range with an excluded address", url, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.9/32"), false},
		{"a name found through a range", url, l("10.0.0.0/24"), l("10.0.0.0/24"), nil, true},
		{"a name of a job that also has a range", url, l("https://app.example.com", "10.0.0.0/24"), l("https://app.example.com", "10.0.0.0/24"), l("10.0.0.9/32"), true},
		{"no earlier targets", url, nil, l("https://app.example.com"), nil, false},
		{"no covered targets", url, l("https://app.example.com"), nil, nil, false},
		{"no place", FindingPlace{}, l("https://app.example.com"), l("https://app.example.com"), nil, false},
		{"IPv6", FindingPlace{Location: "http://[2001:db8::1]:8080/x"}, l("http://[2001:db8::1]:8080"), l("http://[2001:DB8::1]:8080"), nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := PlaceCovered(c.place, c.earlier, c.covered, c.excluded); got != c.want {
				t.Fatalf("PlaceCovered = %v, want %v", got, c.want)
			}
		})
	}
}
