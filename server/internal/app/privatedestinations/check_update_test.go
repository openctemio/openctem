package privatedestinations

import (
	"context"
	"slices"
	"strings"
	"testing"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
)

func entries(cidrs ...string) []Entry {
	out := make([]Entry, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, Entry{CIDR: c})
	}
	return out
}

func store(t *testing.T, svc *Service, cidrs ...string) {
	t.Helper()
	if _, err := svc.Update(context.Background(), cst.SuperAdmin(t), entries(cidrs...), "seed the open ranges", 0, "", ""); err != nil {
		t.Fatal(err)
	}
}

// A range opens something only when part of it is closed now. The open ranges
// cover it together (several stored ranges, in IPv4 and IPv6), not only one at
// a time; widening an open range opens the wider range.
func TestCheckUpdate_OpensOnlyWhatIsClosed(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		open  []string
		save  []string
		opens []string
	}{
		{"nothing open", nil, []string{"10.9.0.0/16"}, []string{"10.9.0.0/16"}},
		{"inside one open range", []string{"10.9.0.0/16"}, []string{"10.9.0.0/16", "10.9.4.0/24"}, nil},
		{"covered by two halves", []string{"10.9.0.0/25", "10.9.0.128/25"}, []string{"10.9.0.0/25", "10.9.0.128/25", "10.9.0.0/24"}, nil},
		{"covered by many small ones", []string{"10.9.0.0/26", "10.9.0.64/26", "10.9.0.128/25"}, []string{"10.9.0.0/24"}, nil},
		{"half covered", []string{"10.9.0.0/25"}, []string{"10.9.0.0/25", "10.9.0.0/24"}, []string{"10.9.0.0/24"}},
		{"a gap in the middle", []string{"10.9.0.0/26", "10.9.0.128/25"}, []string{"10.9.0.0/24"}, []string{"10.9.0.0/24"}},
		{"widening asks for the wider range", []string{"10.9.4.0/24"}, []string{"10.9.4.0/24", "10.9.0.0/16"}, []string{"10.9.0.0/16"}},
		{"narrowing asks for nothing", []string{"10.9.0.0/16"}, []string{"10.9.4.0/24"}, nil},
		{"closing asks for nothing", []string{"10.9.0.0/16"}, nil, nil},
		{"another family", []string{"10.9.0.0/16"}, []string{"fd00:1::/64"}, []string{"fd00:1::/64"}},
		{"ipv6 covered by two halves", []string{"fd00:1::/65", "fd00:1:0:0:8000::/65"}, []string{"fd00:1::/64"}, nil},
		{"ipv6 half covered", []string{"fd00:1::/65"}, []string{"fd00:1::/64"}, []string{"fd00:1::/64"}},
		{"one new beside an old one", []string{"10.9.0.0/16"}, []string{"10.9.0.0/16", "192.168.77.0/24"}, []string{"192.168.77.0/24"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			svc, _, _, _, _ := newSvc()
			if len(c.open) > 0 {
				store(t, svc, c.open...)
			}
			got, err := svc.CheckUpdate(ctx, entries(c.save...), "check what opens")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, c.opens) {
				t.Fatalf("opens %v, want %v", got, c.opens)
			}
		})
	}
}

// A wide range over a lot of small open ones is decided without listing its
// addresses.
func TestCheckUpdate_WideRangeIsNotEnumerated(t *testing.T) {
	svc, _, _, _, _ := newSvc()
	got, err := svc.CheckUpdate(context.Background(), entries("10.0.0.0/8", "fd00::/48"), "check what opens")
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestCheckUpdate_Refusals(t *testing.T) {
	svc, _, _, _, _ := newSvc()
	ctx := context.Background()
	if _, err := svc.CheckUpdate(ctx, entries("10.9.0.0/16"), " "); err == nil {
		t.Fatal("no reason")
	}
	if _, err := svc.CheckUpdate(ctx, entries("not a range"), "check what opens"); err == nil {
		t.Fatal("a bad range")
	}
	svc.SetSignupOpen(true)
	if _, err := svc.CheckUpdate(ctx, entries("10.9.0.0/16"), "check what opens"); err == nil {
		t.Fatal("open sign-up refuses a range")
	}
}

// The approver sees which part of a range is open already.
func TestDescribeOpening(t *testing.T) {
	svc, _, _, _, _ := newSvc()
	store(t, svc, "10.9.4.0/24", "10.9.8.0/24", "192.168.1.0/24")
	got := svc.DescribeOpening(context.Background(), []string{"10.9.0.0/16", "172.16.0.0/12"})
	if !strings.Contains(got, "10.9.0.0/16") || !strings.Contains(got, "10.9.4.0/24") || !strings.Contains(got, "10.9.8.0/24") ||
		strings.Contains(got, "192.168.1.0/24") || !strings.Contains(got, "172.16.0.0/12") {
		t.Fatalf("description %q", got)
	}
}

// Whatever the approval setting, the other administrators are told which
// ranges were added and which were removed, escaped.
func TestUpdate_NoticeNamesTheRanges(t *testing.T) {
	ctx := context.Background()
	svc, _, _, n, _ := newSvc()
	store(t, svc, "10.9.0.0/16")
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), entries("192.168.77.0/24"), "swap the tracker network", 1, "", ""); err != nil {
		t.Fatal(err)
	}
	all := n.All()
	for _, want := range []string{"Added: 192.168.77.0/24", "Removed: 10.9.0.0/16", "10.9.0.0/16", "swap the tracker network"} {
		if !strings.Contains(all, want) {
			t.Fatalf("notice lacks %q:\n%s", want, all)
		}
	}
	// Only a note changes: nothing added or removed.
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), []Entry{{CIDR: "192.168.77.0/24", Note: "tracker"}}, "name the range", 2, "", ""); err != nil {
		t.Fatal(err)
	}
}
