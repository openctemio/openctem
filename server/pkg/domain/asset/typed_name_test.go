package asset

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCheckTypedName(t *testing.T) {
	tests := []struct {
		name    string
		typ     AssetType
		subType string
		want    NameProblem // "" = accepted
	}{
		// Domains: a host name, with the documented cleanup, and nothing else.
		{"example.com", AssetTypeDomain, "", ""},
		{"Shop.Example.COM.", AssetTypeDomain, "", ""},
		{"https://example.com/login", AssetTypeDomain, "", ""},
		{"example.com:8443", AssetTypeDomain, "", ""},
		{"*.example.com", AssetTypeDomain, "", ""},
		{"_dmarc.example.com", AssetTypeSubdomain, "", ""},
		{"bücher.example", AssetTypeDomain, "", ""},
		{"not a domain !!", AssetTypeDomain, "", NameNotHostname},
		{"example.com!!", AssetTypeDomain, "", NameNotHostname},
		{"example", AssetTypeDomain, "", NameNotHostname},
		{"192.0.2.10", AssetTypeDomain, "", NameNotHostname},
		{"exa mple.com", AssetTypeSubdomain, "", NameNotHostname},
		{"-bad.example.com", AssetTypeDomain, "", NameNotHostname},
		{"arn:aws:s3:::bucket:x:y", AssetTypeDomain, "", NameNotHostname},

		// IP addresses.
		{"192.0.2.10", AssetTypeIPAddress, "", ""},
		{"192.0.2.10/32", AssetTypeIPAddress, "", ""},
		{"2001:DB8::1", AssetTypeIPAddress, "", ""},
		{"[2001:db8::1]:443", AssetTypeIPAddress, "", ""},
		{"999.1.2.3 nonsense", AssetTypeIPAddress, "", NameNotIPAddress},
		{"999.1.2.3", AssetTypeIPAddress, "", NameNotIPAddress},
		{"192.0.2.0/24", AssetTypeIPAddress, "", NameNotIPAddress},
		{"example.com", AssetTypeIPAddress, "", NameNotIPAddress},

		// Web addresses: a website, an HTTP service, a discovered URL.
		{"https://app.example.com/login", AssetTypeApplication, "website", ""},
		{"app.example.com", AssetTypeWebsite, "", ""},
		{"http://intranet:8080", AssetTypeApplication, "website", ""},
		{"https://192.0.2.10:8443/x", AssetTypeHTTPService, "", ""},
		{"https://[2001:db8::1]/", AssetTypeService, "http", ""},
		{"not a url", AssetTypeApplication, "website", NameNotURL},
		{"ftp://files.example.com", AssetTypeWebsite, "", NameNotURL},
		{"https://app.example.com:99999", AssetTypeService, "http", NameNotURL},
		{"https://user:pw@app.example.com", AssetTypeDiscoveredURL, "", NameNotURL},
		{"https://", AssetTypeService, "discovered_url", NameNotURL},

		// Open ports.
		{"192.0.2.10:443", AssetTypeOpenPort, "", ""},
		{"db.example.com:5432/tcp", AssetTypeService, "open_port", ""},
		{"[2001:db8::1]:22", AssetTypeOpenPort, "", ""},
		{"192.0.2.10", AssetTypeOpenPort, "", NameNotPort},
		{"192.0.2.10:0", AssetTypeOpenPort, "", NameNotPort},
		{"192.0.2.10:443/icmp", AssetTypeOpenPort, "", NameNotPort},
		{"some port", AssetTypeService, "open_port", NameNotPort},

		// Networks: a plain name is fine; a range must be a real one.
		{"corp-lan", AssetTypeNetwork, "", ""},
		{"Office / Floor 2", AssetTypeNetwork, "", ""},
		{"10.0.0.0/8", AssetTypeNetwork, "ip_block", ""},
		{"2001:db8::/32", AssetTypeSubnet, "", ""},
		{"10.0.0.0/33", AssetTypeNetwork, "", NameNotCIDR},
		{"999.1.2.0/24", AssetTypeSubnet, "", NameNotCIDR},

		// Free-text names are not checked.
		{"Bob's laptop", AssetTypeHost, "", ""},
		{"Billing portal", AssetTypeApplication, "", ""},
		{"Payments API", AssetTypeApplication, "api", ""},
		{"payments gateway", AssetTypeService, "", ""},
		{"anything at all !!", AssetTypeRepository, "", ""},
		{"arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/x/1", AssetTypeService, "http", ""},
		{"", AssetTypeDomain, "", ""},
	}
	for _, tt := range tests {
		t.Run(string(tt.typ)+"/"+tt.subType+"/"+tt.name, func(t *testing.T) {
			err := CheckTypedName(tt.name, tt.typ, tt.subType)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("CheckTypedName(%q) = %v, want accepted", tt.name, err)
				}
				return
			}
			var bad *InvalidNameError
			if !errors.As(err, &bad) || bad.Problem != tt.want {
				t.Fatalf("CheckTypedName(%q) = %v, want %s", tt.name, err, tt.want)
			}
			if !errors.Is(err, shared.ErrValidation) {
				t.Errorf("the refusal is not a validation error")
			}
		})
	}
}

// An accepted name normalizes to a name that is accepted again, so an edit
// that sends the stored name back is never refused.
func TestCheckTypedName_AcceptsItsOwnNormalForm(t *testing.T) {
	for _, tt := range []struct {
		name    string
		typ     AssetType
		subType string
	}{
		{"HTTPS://Shop.Example.com:443/a/", AssetTypeDomain, ""},
		{"[2001:DB8::1]:443", AssetTypeIPAddress, ""},
		{"HTTPS://App.Example.com:443/Login/", AssetTypeApplication, "website"},
		{"DB.Example.com:5432/TCP", AssetTypeService, "open_port"},
		{"[2001:db8::1]:22", AssetTypeService, "open_port"},
		{"10.1.2.3/8", AssetTypeNetwork, ""},
	} {
		if err := CheckTypedName(tt.name, tt.typ, tt.subType); err != nil {
			t.Fatalf("%q refused: %v", tt.name, err)
		}
		stored := NormalizeName(tt.name, tt.typ, tt.subType)
		if err := CheckTypedName(stored, tt.typ, tt.subType); err != nil {
			t.Errorf("stored form %q of %q refused: %v", stored, tt.name, err)
		}
	}
}

// The check never touches what scanners and imports report: NormalizeName
// still takes any name and the entity is still built from it.
func TestTypedNameCheckIsNotPartOfIngest(t *testing.T) {
	for _, name := range []string{"not a domain !!", "999.1.2.3 nonsense"} {
		a, err := NewAsset(name, AssetTypeDomain, CriticalityMedium)
		if err != nil || a.Name() == "" {
			t.Errorf("NewAsset(%q) = %v, want the asset kept", name, err)
		}
	}
}
