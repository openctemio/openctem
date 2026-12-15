package threatintel

import (
	"context"
	"time"
)

// SSVC exploitation values CISA publishes for a CVE (SSVC decision point
// "Exploitation"). Any other value never reaches the platform.
const (
	SSVCExploitationNone   = "none"
	SSVCExploitationPoC    = "poc"
	SSVCExploitationActive = "active"
)

// SSVCRank orders the exploitation values: 0 none (or no entry), 1 poc,
// 2 active. An unknown value ranks 0.
func SSVCRank(exploitation string) int {
	switch exploitation {
	case SSVCExploitationActive:
		return 2
	case SSVCExploitationPoC:
		return 1
	}
	return 0
}

// SSVCEntry is the CISA ADP's SSVC decision points for one CVE, as the
// signed vulnerability release carries them (the "ssvc" intel stream).
type SSVCEntry struct {
	CVEID           string
	Exploitation    string
	Automatable     string
	TechnicalImpact string
	// Updated is the date of the CISA container (the publisher's own date).
	Updated time.Time
}

// SSVCSnapshot is one verified, complete copy of the stream.
type SSVCSnapshot struct {
	// AsOf is the stream's data date; Sequence the release that carried it.
	AsOf     time.Time
	Sequence uint64
	Entries  []SSVCEntry
}

// SSVCStore holds the CISA SSVC values (global reference data, no tenant
// column). The stream is a full copy: applying it replaces the stored set.
type SSVCStore interface {
	// Held returns the data date of the copy the store holds; ok is false
	// before the first apply.
	Held(ctx context.Context) (asOf time.Time, ok bool, err error)
	// Replace makes the snapshot the stored set (upserting changed rows and
	// deleting the ones the stream no longer has) in one transaction. A
	// snapshot not newer than the held copy, or under ShrinkFloor of the
	// stored count, is refused with ErrSSVCShrunk or applied=false.
	Replace(ctx context.Context, snap SSVCSnapshot) (applied bool, err error)
}
