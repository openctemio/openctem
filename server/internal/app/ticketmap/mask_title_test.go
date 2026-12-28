package ticketmap

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The display title is cut to a length; a credential at the cut is masked
// first, or its first half would leave unrecognized.
func TestDisplayTitle_CredentialAtTheCut(t *testing.T) {
	body := "Zq7Rk2Vw9Xb4Nc6Mt8Yp3Ls5"
	token := "gh" + "p_" + body
	for pad := 180; pad <= vulnerability.MaxDisplayTitleRunes; pad++ {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "zap", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetTitle(strings.Repeat("a", pad-1) + " " + token)
		asset := &AssetInfo{Name: "shop.example.test"}
		for where, got := range map[string]string{
			"mapping": safetext.RedactSecrets(FindingValues(f, asset, nil, "https://app.example.test")["finding.display_title"].String()),
			"issue":   safetext.RedactSecrets(ticketing.OutboundDisplayTitle(f, asset.Name)),
		} {
			if strings.Contains(got, body[:8]) {
				t.Fatalf("%s, %d characters before it: a credential left: %q", where, pad, got)
			}
		}
	}
}
