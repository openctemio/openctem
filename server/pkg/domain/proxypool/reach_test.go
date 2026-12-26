package proxypool

import "testing"

func TestNeedsReachConfirm(t *testing.T) {
	entries := func(text string) []ListEntry {
		t.Helper()
		out, err := ParseList(text)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	have := []*Endpoint{{Scheme: SchemeHTTP, Host: "10.0.0.6", Port: 3128}, {Scheme: SchemeSOCKS5, Host: "198.51.100.7", Port: 1080}}
	for name, c := range map[string]struct {
		carries, text string
		want          bool
	}{
		"same list":            {AppliesAll, "http://10.0.0.6:3128\nsocks5://198.51.100.7:1080", false},
		"reordered":            {AppliesAll, "socks5://198.51.100.7:1080#a\nhttp://10.0.0.6:3128", false},
		"names resolved there": {AppliesAll, "socks5h://198.51.100.7:1080", false},
		"removed":              {AppliesAll, "http://10.0.0.6:3128", false},
		"internal added":       {AppliesAll, "http://172.16.0.1:3128\nhttp://[fd00::1]:3128\nhttp://100.64.1.1:3128", false},
		"public added":         {AppliesAll, "http://10.0.0.6:3128\nhttp://198.51.100.8:3128", true},
		"public IPv6 added":    {AppliesAll, "http://[2001:4860:4860::8888]:3128", true},
		"another port":         {AppliesAll, "socks5://198.51.100.7:1081", true},
		"name added":           {AppliesAll, "http://proxy.example.com:3128", true},
		"public pool":          {AppliesPublic, "http://198.51.100.8:3128\nhttp://proxy.example.com:3128", false},
	} {
		p := &Pool{Carries: c.carries, Endpoints: have}
		if got := p.NeedsReachConfirm(entries(c.text)); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
