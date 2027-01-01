package asset

import "testing"

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"00:1A:2B:3C:4D:5E", "00:1a:2b:3c:4d:5e", true},
		{"00-1a-2b-3c-4d-5e", "00:1a:2b:3c:4d:5e", true},
		{"001A2B3C4D5E", "00:1a:2b:3c:4d:5e", true},
		{"02:42:ac:11:00:02", "", false}, // Docker: locally administered
		{"ff:ff:ff:ff:ff:ff", "", false}, // broadcast
		{"01:00:5e:00:00:01", "", false}, // multicast
		{"00:00:00:00:00:00", "", false},
		{"00:00:5e:00:01:0a", "", false}, // VRRP virtual router
		{"00:00:0c:07:ac:01", "", false}, // HSRP
		{"00:05:9a:3c:7a:00", "", false}, // Cisco AnyConnect, shared by every install
		{"50:50:54:50:30:30", "", false}, // Windows WAN Miniport
		{"not-a-mac", "", false},
	}
	for _, tt := range tests {
		got, ok := NormalizeMAC(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("NormalizeMAC(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestNormalizeIdentifierPlaceholders(t *testing.T) {
	for _, tt := range []struct {
		kind IdentifierKind
		in   string
		ok   bool
	}{
		{IdentifierBIOSUUID, "00000000-0000-0000-0000-000000000000", false},
		{IdentifierBIOSUUID, "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", false},
		{IdentifierBIOSUUID, "03000200-0400-0500-0006-000700080009", false},
		{IdentifierBIOSUUID, "{4C4C4544-0042-3510-8051-B4C04F4E4D32}", true},
		{IdentifierSerial, "To be filled by O.E.M.", false},
		{IdentifierSerial, "Default string", false},
		{IdentifierSerial, "B5QNM32", true},
		{IdentifierHostname, "localhost", false},
		{IdentifierHostname, "10.0.0.1", false},
		{IdentifierIP, "127.0.0.1", false},
		{IdentifierIP, "::ffff:10.0.0.1", true},
		{IdentifierCloudID, "I-0ABC123", true},
	} {
		if _, ok := NormalizeIdentifier(tt.kind, tt.in); ok != tt.ok {
			t.Errorf("NormalizeIdentifier(%s, %q) ok = %v, want %v", tt.kind, tt.in, ok, tt.ok)
		}
	}
	if v, _ := NormalizeIdentifier(IdentifierBIOSUUID, "{4C4C4544-0042-3510-8051-B4C04F4E4D32}"); v != "4c4c4544-0042-3510-8051-b4c04f4e4d32" {
		t.Errorf("BIOS UUID not canonical: %q", v)
	}
	if v, _ := NormalizeIdentifier(IdentifierCloudID, "arn:aws:ec2:us-east-1:123:instance/i-0ABC"); v != "arn:aws:ec2:us-east-1:123:instance/i-0ABC" {
		t.Errorf("ARN case changed: %q", v)
	}
}

func TestIdentifierKindOrder(t *testing.T) {
	order := []IdentifierKind{IdentifierHostID, IdentifierCloudID, IdentifierBIOSUUID, IdentifierSerial,
		IdentifierDirectoryObjectID, IdentifierMAC, IdentifierSCMRepoID, IdentifierFQDN, IdentifierHostname, IdentifierIP}
	for i := 1; i < len(order); i++ {
		if order[i-1].Rank() >= order[i].Rank() {
			t.Fatalf("%s must rank above %s", order[i-1], order[i])
		}
	}
	for _, k := range order {
		strong := k.Rank() <= IdentifierSCMRepoID.Rank()
		if k.IsStrong() != strong {
			t.Errorf("%s IsStrong = %v", k, k.IsStrong())
		}
	}
	if IdentifierMAC.IsSingleValued() {
		t.Error("a host has several MACs; MAC must not veto")
	}
}

func TestSCMRepoIdentifier(t *testing.T) {
	if got := SCMRepoIdentifier("github.com/acme/repo", "123"); got != "github.com:123" {
		t.Errorf("got %q", got)
	}
	if got := SCMRepoIdentifier("acme/repo", "123"); got != "123" {
		t.Errorf("got %q", got)
	}
}

// A directory objectGUID is a strong, single-valued identifier in one
// canonical form; anything that is not a GUID is refused.
func TestNormalizeDirectoryObjectID(t *testing.T) {
	k := IdentifierDirectoryObjectID
	if !k.IsValid() || !k.IsStrong() || !k.IsSingleValued() {
		t.Fatalf("directory_object_id: valid=%v strong=%v single=%v", k.IsValid(), k.IsStrong(), k.IsSingleValued())
	}
	want := "6f9619ff-8b86-d011-b42d-00c04fc964ff"
	for _, in := range []string{want, "{6F9619FF-8B86-D011-B42D-00C04FC964FF}", " 6f9619ff8b86d011b42d00c04fc964ff "} {
		if got, ok := NormalizeIdentifier(k, in); !ok || got != want {
			t.Errorf("NormalizeIdentifier(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "pc01", "00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff", "6f9619ff-8b86-d011-b42d-00c04fc964", "zz9619ff-8b86-d011-b42d-00c04fc964ff"} {
		if got, ok := NormalizeIdentifier(k, in); ok {
			t.Errorf("NormalizeIdentifier(%q) = %q, accepted", in, got)
		}
	}
}

// Addresses every machine has, or that belong to nobody in particular, do
// not identify one; every other address does, private ranges included.
func TestAddressIdentifiesMachine(t *testing.T) {
	for in, want := range map[string]bool{
		"127.0.0.1": false, "127.8.9.10": false, "::1": false, "::ffff:127.0.0.1": false,
		"0.0.0.0": false, "::": false,
		"169.254.10.20": false, "fe80::1": false, "febf::1": false, "::ffff:169.254.1.1": false,
		"224.0.0.251": false, "239.1.2.3": false, "ff02::1": false, "255.255.255.255": false,
		"100.64.0.0": false, "100.64.0.5": false, "100.127.255.255": false, "::ffff:100.64.0.5": false,
		"": false, "web01": false, "fe80::1%eth0": false, "10.0.0.0/8": false,

		"100.63.255.255": true, "100.128.0.0": true, "128.0.0.1": true, "126.255.255.255": true,
		"10.0.0.5": true, "172.16.0.1": true, "172.17.0.1": true, "192.168.122.1": true, "10.0.2.15": true,
		"203.0.113.9": true, "::ffff:203.0.113.9": true, "2001:db8::1": true, "fd00::1": true, "fec0::1": true,
	} {
		if got := AddressIdentifiesMachine(in); got != want {
			t.Errorf("AddressIdentifiesMachine(%q) = %v, want %v", in, got, want)
		}
	}
}

// The identifiers of an asset follow the same rule.
func TestNormalizeIdentifier_Address(t *testing.T) {
	for in, want := range map[string]string{
		"169.254.10.20": "", "fe80::1": "", "100.64.0.5": "", "127.0.0.1": "", "0.0.0.0": "", "224.0.0.1": "",
		"[2001:DB8::1]": "2001:db8::1", "::ffff:10.0.0.5": "10.0.0.5", "172.17.0.1": "172.17.0.1",
	} {
		if got, ok := NormalizeIdentifier(IdentifierIP, in); got != want || ok != (want != "") {
			t.Errorf("NormalizeIdentifier(ip, %q) = %q, %v, want %q", in, got, ok, want)
		}
	}
}

func TestIsGenericHostName(t *testing.T) {
	for in, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "localhost.localdomain": true, "ubuntu": true, "raspberrypi": true,
		"localhost#10.0.0.6": true, "ubuntu#2001:db8::6": true,
		"": false, "ubuntu01": false, "ubuntu.example.com": false, "ip-10-0-0-5": false, "web01": false, "web01#a": false, "10.0.0.5": false,
	} {
		if got := IsGenericHostName(in); got != want {
			t.Errorf("IsGenericHostName(%q) = %v, want %v", in, got, want)
		}
	}
}

// A name many machines share identifies none of them.
func TestNormalizeIdentifier_GenericName(t *testing.T) {
	for in, want := range map[string]bool{"ubuntu": false, "Ubuntu.": false, "localhost.localdomain": false, "raspberrypi": false, "ubuntu01": true, "ubuntu.example.com": true} {
		for _, k := range []IdentifierKind{IdentifierHostname, IdentifierFQDN} {
			if _, ok := NormalizeIdentifier(k, in); ok != want {
				t.Errorf("NormalizeIdentifier(%s, %q) ok = %v, want %v", k, in, ok, want)
			}
		}
	}
}
