package vulnbundle

import (
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
	"github.com/openctemio/openctem/server/pkg/feedsign"
)

// The "ssvc" intel stream: the SSVC decision points of the CISA ADP
// container of each CVE List record (CISA Vulnrichment), one entry per CVE,
// sorted by id. The collector validates the same rules; a platform that
// does not know the stream skips it, and an older release without it is
// normal.
const (
	IntelStreamSSVC = "ssvc"

	MaxIntelSSVCRecords = 400_000
	MaxIntelSSVCBytes   = 32 << 20
)

type intelSSVCLine struct {
	CVE             string `json:"cve"`
	Exploitation    string `json:"exploitation"`
	Automatable     string `json:"automatable,omitempty"`
	TechnicalImpact string `json:"technical_impact,omitempty"`
	Updated         string `json:"updated"`
}

// ParseIntelSSVC checks the SSVC entries file against the verified manifest
// (size and SHA-256) and decodes it: every line strictly, ids ascending and
// unique, exploitation one of none, poc, active (any other value refuses the
// stream: the signed collector never writes one), the count as the manifest
// states.
func ParseIntelSSVC(gz []byte, s *IntelStream) ([]threatintel.SSVCEntry, error) {
	zr, err := openIntelStream(gz, s, MaxIntelSSVCBytes, MaxIntelSSVCRecords)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := make([]threatintel.SSVCEntry, 0, s.File.Records)
	last := ""
	err = scanLines(&limited{r: zr, left: 8 * MaxIntelSSVCBytes}, func(line []byte) error {
		var e intelSSVCLine
		if err := feedsign.DecodeStrict(line, &e); err != nil {
			return err
		}
		if len(out) >= s.File.Records {
			return errors.New("more entries than the manifest states")
		}
		if !validIntelCVE(e.CVE) || e.CVE <= last {
			return fmt.Errorf("entry %q is malformed, repeated or out of order", e.CVE)
		}
		last = e.CVE
		switch e.Exploitation {
		case threatintel.SSVCExploitationNone, threatintel.SSVCExploitationPoC, threatintel.SSVCExploitationActive:
		default:
			return fmt.Errorf("entry %s: exploitation %q", e.CVE, e.Exploitation)
		}
		if e.Automatable != "" && e.Automatable != "yes" && e.Automatable != "no" {
			return fmt.Errorf("entry %s: automatable %q", e.CVE, e.Automatable)
		}
		if e.TechnicalImpact != "" && e.TechnicalImpact != "partial" && e.TechnicalImpact != "total" {
			return fmt.Errorf("entry %s: technical impact %q", e.CVE, e.TechnicalImpact)
		}
		updated, err := time.Parse(time.RFC3339, e.Updated)
		if err != nil {
			return fmt.Errorf("entry %s: updated: %w", e.CVE, err)
		}
		out = append(out, threatintel.SSVCEntry{CVEID: e.CVE, Exploitation: e.Exploitation,
			Automatable: e.Automatable, TechnicalImpact: e.TechnicalImpact, Updated: updated.UTC()})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("intel ssvc: %w", err)
	}
	if len(out) != s.File.Records {
		return nil, fmt.Errorf("intel ssvc: %d entries, the manifest states %d", len(out), s.File.Records)
	}
	return out, nil
}
