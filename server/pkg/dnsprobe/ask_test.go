package dnsprobe

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"
)

func wireClient(t *testing.T, w *wire) *Client {
	t.Helper()
	c, err := New(Config{Server: testResolver, QPS: 10000, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	c.dial = w.dial
	c.ipAllowed = func(ip net.IP) bool { return !ip.IsPrivate() && !ip.IsLoopback() }
	return c
}

// Every zone the contract records, served as real DNS messages, gives the
// output the contract's collector gives: this client and the sensor's read
// the same answers.
func TestAsk_RecordedZones(t *testing.T) {
	all := zones.All()
	if len(all) < 10 {
		t.Fatalf("%d zones", len(all))
	}
	for _, z := range all {
		t.Run(z.Name, func(t *testing.T) {
			ctx := context.Background()
			want, err := dnsposture.Collect(ctx, &zones.Asker{Zone: z}, z.Input, dnsposture.Options{})
			if err != nil {
				t.Fatal(err)
			}
			w := &wire{t: t, zone: z}
			got, err := dnsposture.Collect(ctx, wireClient(t, w), z.Input, dnsposture.Options{})
			if err != nil {
				t.Fatal(err)
			}
			for i := range want.Answers { // a network failure without a response reads as a timeout
				if want.Answers[i].Reason == dnsposture.ReasonNetwork {
					want.Answers[i].Reason = dnsposture.ReasonTimeout
				}
			}
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(got)
			if string(a) != string(b) {
				t.Fatalf("got  %s\nwant %s", b, a)
			}
		})
	}
}

// A name server address outside the platform's address policy is never
// dialed.
func TestAsk_ServerPolicy(t *testing.T) {
	w := &wire{t: t}
	c := wireClient(t, w)
	for _, s := range []string{"10.0.0.53", "127.0.0.1", "fe80::1%eth0", "ns1.example.com"} {
		if _, err := c.Ask(context.Background(), dnsposture.Question{Name: "example.com", Type: "SOA", Server: s}); err == nil {
			t.Errorf("%s: asked", s)
		}
	}
	if len(w.dialed) != 0 {
		t.Fatalf("dialed %v", w.dialed)
	}
	if _, err := c.Ask(context.Background(), dnsposture.Question{Name: "example.com", Type: "ANY"}); err == nil || slices.Contains(w.dialed, "udp "+testResolver) {
		t.Fatalf("an unknown type was asked: %v %v", err, w.dialed)
	}
}
