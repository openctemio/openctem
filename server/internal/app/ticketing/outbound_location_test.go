package ticketing

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The location a tracker may receive: as shown in the console when the whole
// finding may leave; for a secret or a data exposure finding only the place,
// without what a request carried.
func TestOutboundLocation(t *testing.T) {
	exposure := func(t *testing.T) *vulnerability.Finding {
		f := titledFinding(t, vulnerability.FindingSourceDAST, "records")
		if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
			t.Fatal(err)
		}
		return f
	}
	secret := func(t *testing.T) *vulnerability.Finding {
		return titledFinding(t, vulnerability.FindingSourceSecret, "AWS key")
	}
	full := func(t *testing.T) *vulnerability.Finding {
		return titledFinding(t, vulnerability.FindingSourceDAST, "XSS")
	}
	cases := []struct {
		name string
		f    func(*testing.T) *vulnerability.Finding
		in   string
		want string
	}{
		{"full content as reported", full, "https://app.example.com/u?q=1#top", "https://app.example.com/u?q=1#top"},
		{"query dropped", exposure, "https://app.example.com/u?mail=a@example.com", "https://app.example.com/u"},
		{"encoded address in the query", exposure, "https://app.example.com/u?mail=a%40example.com", "https://app.example.com/u"},
		{"fragment dropped", exposure, "https://app.example.com/u#a@example.com", "https://app.example.com/u"},
		{"user part dropped", secret, "https://bob:hunter2@app.example.com:8443/u", "https://app.example.com:8443/u"},
		{"user part that breaks the URL", secret, "https://bob:hunter2#x@app.example.com/u", ""},
		{"user part with a slash", secret, "https://bob:hunter2/x@app.example.com/u", ""},
		{"IPv6 host", exposure, "https://[2001:db8::1]:8443/u?id=1", "https://[2001:db8::1]:8443/u"},
		{"address in the path masked", exposure, "https://app.example.com/users/a@example.com/orders", "https://app.example.com/users/***@example.com/orders"},
		{"path parameter dropped", secret, "https://app.example.com/u;jsessionid=0123456789/orders", "https://app.example.com/u/orders"},
		{"method before the URL", exposure, "GET https://app.example.com/u?mail=a@example.com", "GET https://app.example.com/u"},
		{"malformed URL", exposure, "https://app.example.com/%zz?mail=a@example.com", "https://app.example.com/%zz"},
		{"endpoint without a host", exposure, "/v1/users?mail=a@example.com&next=/x/y/z", "v1/users"},
		{"host without a scheme", secret, "app.example.com/u#access_token=0123456789", "app.example.com/u"},
		{"code path", secret, "services/billing/config.yaml", "services/billing/config.yaml"},
		{"code path with a number sign", secret, "samples/C#/appsettings.json", "samples/C#/appsettings.json"},
		{"sensor path", secret, "/var/lib/openctem/workspaces/t/j-1/src/app.env", "src/app.env"},
		{"nothing known", secret, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f(t)
			f.SetLocation(tc.in, 0, 0, 0, 0)
			if got := OutboundLocation(f); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildIssueBody_LocationCarriesNoRequestData(t *testing.T) {
	for name, src := range map[string]vulnerability.FindingSource{"data exposure": vulnerability.FindingSourceDAST, "secret": vulnerability.FindingSourceSecret} {
		t.Run(name, func(t *testing.T) {
			f := titledFinding(t, src, "records")
			if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
				t.Fatal(err)
			}
			f.SetLocation("https://app.example.com/u?mail=a@example.com", 0, 0, 0, 0)
			body := buildIssueBody(f, DataFlowSection{})
			if strings.Contains(body, "a@example.com") || !strings.Contains(body, "app.example.com/u") {
				t.Fatalf("issue body:\n%s", body)
			}
		})
	}
}

// The title names the asset, whose name can be the URL that exposes the data.
func TestIssueTitle_AssetNameCarriesNoRequestData(t *testing.T) {
	f := titledFinding(t, vulnerability.FindingSourceDAST, "records")
	if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"https://app.example.com/u?mail=a@example.com&phone=0901234567": "Data exposure finding on https://app.example.com/u",
		"a@example.com":   "Data exposure finding on " + safetext.EmailMask + "@example.com",
		"app.example.com": "Data exposure finding on app.example.com",
	} {
		if got := issueTitle(f, name); !strings.HasSuffix(got, "] "+want) {
			t.Errorf("asset %q: title %q", name, got)
		}
	}
}
