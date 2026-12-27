package ticketing

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func exposureFinding(t *testing.T, title string) *vulnerability.Finding {
	t.Helper()
	f := titledFinding(t, vulnerability.FindingSourceDAST, title)
	if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOutboundTaskText(t *testing.T) {
	plain := titledFinding(t, vulnerability.FindingSourceSAST, "SQL injection")
	exposure := exposureFinding(t, "Records of Jane Doe")
	secret := titledFinding(t, vulnerability.FindingSourceSecret, "Key of a@example.com")
	const words = "Ask Jane (a@example.com, 0901234567, id 001203004567, card 4111 1111 1111 1111), password=hunter2222, before 2026-12-24.\nSecond line."
	const masked = "Ask Jane (***@example.com, ***, id ***, card ***), password=[REDACTED] before 2026-12-24.\nSecond line."

	cases := map[string]struct {
		members              []*vulnerability.Finding
		title, desc          string
		wantTitle, wantDescr string
	}{
		"no such finding: unchanged":        {[]*vulnerability.Finding{plain}, "Call 0901234567", words, "Call 0901234567", words},
		"no finding: unchanged":             {nil, "Call 0901234567", words, "Call 0901234567", words},
		"copy of a data exposure title":     {[]*vulnerability.Finding{plain, exposure}, " records of  Jane Doe", words, PersonalDataTitle, masked},
		"copy of a secret's title":          {[]*vulnerability.Finding{secret}, "Key of a@example.com", "", "Key of ***@example.com", ""},
		"a person's title":                  {[]*vulnerability.Finding{exposure}, "Close the export for 0901234567", "Plain words", "Close the export for ***", "Plain words"},
		"copy of another finding's title":   {[]*vulnerability.Finding{plain, exposure}, "SQL injection", "", "SQL injection", ""},
		"one such finding among many plain": {[]*vulnerability.Finding{plain, plain, secret}, "a@example.com", "", "***@example.com", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := OutboundTaskText(&remediation.Task{Title: tc.title, ActionTitle: tc.title, Description: tc.desc}, tc.members)
			if got.Title != tc.wantTitle || got.Action != tc.wantTitle || got.Description != tc.wantDescr {
				t.Fatalf("got %+v\nwant title %q, description %q", got, tc.wantTitle, tc.wantDescr)
			}
			if again := OutboundTaskTitle(tc.title, tc.members); again != tc.wantTitle {
				t.Errorf("title alone %q", again)
			}
		})
	}
}

// The place stays, the value in the path goes.
func TestOutboundLocation_PathValues(t *testing.T) {
	exposure := exposureFinding(t, "records")
	secret := titledFinding(t, vulnerability.FindingSourceSecret, "key")
	plain := titledFinding(t, vulnerability.FindingSourceDAST, "xss")
	const in = "https://app.example.com:8443/api/v2/users/0901234567/orders/42?x=1"
	for name, tc := range map[string]struct {
		f        *vulnerability.Finding
		in, want string
	}{
		"phone":               {exposure, in, "https://app.example.com:8443/api/v2/users/***/orders/42"},
		"encoded phone":       {exposure, "https://app.example.com/u/%2B84901234567/x", "https://app.example.com/u/***/x"},
		"spaced phone":        {exposure, "https://app.example.com/u/0901%20234%20567", "https://app.example.com/u/***"},
		"e-mail address":      {exposure, "https://app.example.com/u/a@example.com/x", "https://app.example.com/u/***@example.com/x"},
		"encoded address":     {exposure, "https://app.example.com/u/a%40example.com/x", "https://app.example.com/u/***%40example.com/x"},
		"identity number":     {exposure, "/citizens/001203004567/file", "/citizens/***/file"},
		"no scheme":           {exposure, "app.example.com/u/0901234567", "app.example.com/u/***"},
		"ordinary parts stay": {exposure, "https://192.168.100.200:8443/v1.2.3/12345678-1234-1234-1234-123456789012/7", "https://192.168.100.200:8443/v1.2.3/12345678-1234-1234-1234-123456789012/7"},
		"a dated file":        {exposure, "migrations/20261224103000_users.up.sql", "migrations/20261224103000_users.up.sql"},
		"secret: as before":   {secret, in, "https://app.example.com:8443/api/v2/users/0901234567/orders/42"},
		"any other: whole":    {plain, in, in},
	} {
		t.Run(name, func(t *testing.T) {
			tc.f.SetLocation(tc.in, 0, 0, 0, 0)
			// A location is shown the way the console shows a path.
			if got, want := OutboundLocation(tc.f), vulnerability.DisplayPath(tc.want); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
			if tc.f != plain && name != "a dated file" {
				if got := OutboundAssetName(tc.f, tc.in); got != tc.want {
					t.Errorf("as an asset name: got %q, want %q", got, tc.want)
				}
			}
		})
	}
}
