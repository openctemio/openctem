package retest

import "testing"

func TestEndpointFor(t *testing.T) {
	const odd = "/cgi-bin/%%32%65/bin/sh"
	cases := []struct {
		name string
		in   endpointFacts
		want string
		src  EndpointSource
	}{
		{"recorded", endpointFacts{recorded: "https://a.example.com/x", detected: []string{"http://a.example.com/x"}, asset: "a.example.com"}, "https://a.example.com", EndpointRecorded},
		{"recorded with a stray percent", endpointFacts{recorded: "http://10.0.0.5" + odd, asset: "10.0.0.5"}, "http://10.0.0.5", EndpointRecorded},
		{"evidence", endpointFacts{detected: []string{"http://10.0.0.5" + odd}, port: 80, service: "http", asset: "10.0.0.5"}, "http://10.0.0.5", EndpointEvidence},
		{"evidence, https on another port", endpointFacts{detected: []string{"https://10.0.0.5:8443" + odd}, port: 8443, service: "https", asset: "10.0.0.5"}, "https://10.0.0.5:8443", EndpointEvidence},
		{"evidence, IPv6", endpointFacts{detected: []string{"http://[2001:db8::1]:8080" + odd}, asset: "2001:db8::1"}, "http://[2001:db8::1]:8080", EndpointEvidence},
		{"evidence names another host", endpointFacts{detected: []string{"http://b.example.net" + odd}, port: 80, service: "http", asset: "10.0.0.5"}, "http://10.0.0.5", EndpointService},
		{"evidence names another host, nothing else known", endpointFacts{detected: []string{"http://b.example.net" + odd}, asset: "10.0.0.5"}, "10.0.0.5", EndpointAsset},
		{"the next evidence is used", endpointFacts{detected: []string{"http://b.example.net/", "http://10.0.0.5" + odd}, asset: "10.0.0.5"}, "http://10.0.0.5", EndpointEvidence},
		{"evidence with userinfo", endpointFacts{detected: []string{"http://b@10.0.0.5" + odd}, asset: "10.0.0.5"}, "10.0.0.5", EndpointAsset},
		{"evidence with a trailing dot", endpointFacts{detected: []string{"http://a.example.com./"}, asset: "a.example.com"}, "a.example.com", EndpointAsset},
		{"evidence with a look-alike letter", endpointFacts{detected: []string{"http://\u212A.example.com/"}, asset: "k.example.com"}, "k.example.com", EndpointAsset},
		{"evidence of another port than the finding's", endpointFacts{detected: []string{"http://10.0.0.5:9000/"}, port: 80, service: "http", asset: "10.0.0.5"}, "http://10.0.0.5", EndpointService},
		{"evidence of another scheme", endpointFacts{detected: []string{"ftp://10.0.0.5/"}, asset: "10.0.0.5"}, "10.0.0.5", EndpointAsset},
		{"service https on another port", endpointFacts{port: 8443, service: "https", asset: "10.0.0.5"}, "https://10.0.0.5:8443", EndpointService},
		{"service on IPv6", endpointFacts{port: 8080, service: "http", asset: "2001:db8::1"}, "http://[2001:db8::1]:8080", EndpointService},
		{"a service that is not web", endpointFacts{port: 6379, service: "redis", asset: "10.0.0.5"}, "10.0.0.5", EndpointAsset},
		{"a web service over udp", endpointFacts{port: 443, service: "https", transport: "udp", asset: "10.0.0.5"}, "10.0.0.5", EndpointAsset},
		{"nothing known", endpointFacts{asset: "10.0.0.5"}, "10.0.0.5", EndpointAsset},
		{"recorded with a capital letter", endpointFacts{recorded: "http://A.Example.com/x", asset: "a.example.com"}, "http://a.example.com", EndpointRecorded},
		{"evidence on a network asset", endpointFacts{detected: []string{"http://10.0.0.0/"}, asset: "10.0.0.0/24"}, "10.0.0.0/24", EndpointAsset},
		{"a network asset has no host", endpointFacts{port: 80, service: "http", asset: "10.0.0.0/24"}, "10.0.0.0/24", EndpointAsset},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, src := endpointFor(c.in); got != c.want || src != c.src {
				t.Errorf("endpointFor = %q %s, want %q %s", got, src, c.want, c.src)
			}
		})
	}
}
