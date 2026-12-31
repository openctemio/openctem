package runlog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

var testWindow = Window{
	From: time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC),
	To:   time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC),
}

func TestParse_FullSummary(t *testing.T) {
	raw := json.RawMessage(`{"v":1,"tool":"nuclei","tool_version":"3.4.2",
		"egress":{"via":"proxy","endpoints":["0b7c3a1e-8f7d-4c1e-9d1a-2f3e4b5c6d7e","nope"]},
		"checks":["tech-detect","cve-2024-0001","cve-2024-0001","<script>","a b"],"checks_total":1830,
		"hosts":[
		 {"host":"App.Example.com.","addrs":["203.0.113.5","bad"],"requests":512,"connections":40,
		  "first_at":"2026-12-20T08:01:02Z","last_at":"2026-12-20T08:09:40Z",
		  "status":{"2xx":300,"3xx":10,"4xx":150,"5xx":2,"error":50}},
		 {"host":"https://app.example.com:8443/login?x=1","requests":8},
		 {"host":"other.example.org","requests":1}
		],"hosts_total":3}`)
	l, ok := Parse(raw, []string{"https://app.example.com"}, testWindow)
	if !ok {
		t.Fatal("not parsed")
	}
	if l.Tool != "nuclei" || l.ToolVersion != "3.4.2" || l.Via != ViaProxy || len(l.Endpoints) != 1 {
		t.Fatalf("header: %+v", l)
	}
	if got := strings.Join(l.Checks, ","); got != "cve-2024-0001,tech-detect" || l.ChecksTotal != 1830 {
		t.Fatalf("checks %q total %d", got, l.ChecksTotal)
	}
	if len(l.Hosts) != 2 || l.HostsTotal != 3 {
		t.Fatalf("hosts: %+v total %d", l.Hosts, l.HostsTotal)
	}
	h := l.Hosts[0]
	// The URL row of the same host is merged into it.
	if h.Host != "app.example.com" || h.Requests != 520 || h.Connections != 40 || h.Status.S4xx != 150 || h.Status.Error != 50 {
		t.Fatalf("host: %+v", h)
	}
	if len(h.Addrs) != 1 || h.Addrs[0].String() != "203.0.113.5" || h.OutsideTargets || h.ChecksTotal != 1830 {
		t.Fatalf("host detail: %+v", h)
	}
	if h.FirstAt != time.Date(2026, 12, 20, 8, 1, 2, 0, time.UTC) || h.LastAt != time.Date(2026, 12, 20, 8, 9, 40, 0, time.UTC) {
		t.Fatalf("times: %v %v", h.FirstAt, h.LastAt)
	}
	// A host outside the targets is kept and marked, never dropped.
	if o := l.Hosts[1]; o.Host != "other.example.org" || !o.OutsideTargets {
		t.Fatalf("outside host: %+v", o)
	}
}

func TestParse_RefusesWhatItCannotRead(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":         ``,
		"not an object": `[1,2]`,
		"other version": `{"v":2,"hosts":[]}`,
		"no version":    `{"hosts":[]}`,
	} {
		if _, ok := Parse(json.RawMessage(raw), nil, testWindow); ok {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, ok := Parse(json.RawMessage(`{"v":1,"tool":"`+strings.Repeat("x", maxRawBytes)+`"}`), nil, testWindow); ok {
		t.Error("oversized: parsed")
	}
}

func TestParse_BoundsAndClamps(t *testing.T) {
	var hosts []string
	for i := range MaxHosts + 10 {
		hosts = append(hosts, fmt.Sprintf(`{"host":"h%d.example.com","requests":1e15,"first_at":"1999-01-01T00:00:00Z","last_at":"2999-01-01T00:00:00Z"}`, i))
	}
	raw := json.RawMessage(`{"v":1,"egress":{"via":"anything"},"hosts":[` + strings.Join(hosts, ",") + `]}`)
	l, ok := Parse(raw, []string{"example.com"}, testWindow)
	if !ok {
		t.Fatal("not parsed")
	}
	if len(l.Hosts) != MaxHosts || l.HostsTotal != MaxHosts+10 || l.Via != ViaUnknown {
		t.Fatalf("hosts %d total %d via %q", len(l.Hosts), l.HostsTotal, l.Via)
	}
	h := l.Hosts[0]
	if h.Requests != MaxCount || h.FirstAt != testWindow.From || h.LastAt != testWindow.To || h.OutsideTargets {
		t.Fatalf("clamped host: %+v", h)
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":                "example.com",
		"example.com:8443":            "example.com",
		"https://a.example.com/x?y=1": "a.example.com",
		"[2001:db8::1]:443":           "2001:db8::1",
		"::ffff:198.51.100.7":         "198.51.100.7",
		"198.51.100.7":                "198.51.100.7",
		"bad host":                    "",
		"user@example.com":            "",
		"":                            "",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTargetSet(t *testing.T) {
	l, _ := Parse(json.RawMessage(`{"v":1,"hosts":[
		{"host":"198.51.100.9"},{"host":"www.example.com"},{"host":"203.0.113.1"},{"host":"named.example.net","addrs":["198.51.100.20"]}]}`),
		[]string{"198.51.100.0/24", "example.com"}, testWindow)
	want := map[string]bool{"198.51.100.9": false, "www.example.com": false, "203.0.113.1": true, "named.example.net": false}
	for _, h := range l.Hosts {
		if h.OutsideTargets != want[h.Host] {
			t.Errorf("%s outside=%v", h.Host, h.OutsideTargets)
		}
	}
	// No readable targets: nothing is marked.
	l, _ = Parse(json.RawMessage(`{"v":1,"hosts":[{"host":"x.example.org"}]}`), nil, testWindow)
	if l.Hosts[0].OutsideTargets {
		t.Error("no targets: marked outside")
	}
}

// The checks that could not leave the sensor have no host; the others got no
// answer from some hosts and are not counted.
func TestParse_CountsTheChecksThatWereNotSent(t *testing.T) {
	w := Window{From: time.Now().Add(-time.Hour), To: time.Now()}
	for in, want := range map[string]int{
		`[{"check":"ftp"},{"check":"ftp"},{"check":"redis","hosts":[]},{"check":"web","hosts":["a.example.com"]},{"check":"<b>"}]`: 2,
		`[]`: 0, `"x"`: 0, `null`: 0,
	} {
		l, ok := Parse(json.RawMessage(`{"v":1,"tool":"nuclei","checks_not_run":`+in+`}`), nil, w)
		if !ok || l.ChecksNotSent != want {
			t.Errorf("%s: %d (read %v), want %d", in, l.ChecksNotSent, ok, want)
		}
	}
}
