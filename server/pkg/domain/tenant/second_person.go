package tenant

// The "second person" settings: in which matters this organization asks a
// second person to agree (server/docs/specs/second-person-settings.md).

import (
	"time"
)

// The matters a second person can be asked for. Each key is one row of the
// Approvals settings; some are stored in this section, the others in the
// setting that already holds them.
const (
	SecondPersonFPApproval         = "fp_approval"
	SecondPersonAcceptApproval     = "accept_approval"
	SecondPersonAssetOwner         = "asset_owner"
	SecondPersonAIRequests         = "ai_requests"
	SecondPersonVerifyFix          = "verify_fix"
	SecondPersonBulkLimit          = "bulk_limit"
	SecondPersonContentSource      = "content_source"
	SecondPersonProofToClose       = "proof_to_close"
	SecondPersonScanApproval       = "scan_approval"
	SecondPersonHighRiskAutomation = "high_risk_automation"
	SecondPersonContentInstall     = "content_install"
)

// SecondPersonOffDelay is how long turning a rule off (or lowering it) waits.
const SecondPersonOffDelay = 24 * time.Hour

// SecondPersonKeys lists every matter, in the order the settings show them.
func SecondPersonKeys() []string {
	return []string{
		SecondPersonFPApproval, SecondPersonAcceptApproval, SecondPersonAssetOwner,
		SecondPersonAIRequests, SecondPersonVerifyFix, SecondPersonBulkLimit,
		SecondPersonContentSource, SecondPersonProofToClose, SecondPersonScanApproval,
		SecondPersonHighRiskAutomation, SecondPersonContentInstall,
	}
}

// SecondPersonStoredKeys are the switches stored in this section.
func SecondPersonStoredKeys() []string {
	return []string{
		SecondPersonAssetOwner, SecondPersonAIRequests, SecondPersonVerifyFix,
		SecondPersonBulkLimit, SecondPersonContentSource,
	}
}

// SecondPersonWired reports whether the platform enforces the matter's
// choice. A matter that is not enforced yet cannot be saved and is never
// reported as on or off.
func SecondPersonWired(key string) bool {
	switch key {
	case SecondPersonFPApproval, SecondPersonAcceptApproval, SecondPersonProofToClose,
		SecondPersonScanApproval, SecondPersonHighRiskAutomation, SecondPersonContentInstall:
		return true
	}
	return false
}

// SecondPersonSettings is the section Settings.second_person. A nil switch
// was never chosen and reads as off; an unreadable section is an error for
// the reader, never off.
type SecondPersonSettings struct {
	AssetOwner    *bool `json:"asset_owner,omitempty"`
	AIRequests    *bool `json:"ai_requests,omitempty"`
	VerifyFix     *bool `json:"verify_fix,omitempty"`
	BulkLimit     *bool `json:"bulk_limit,omitempty"`
	ContentSource *bool `json:"content_source,omitempty"`
	// PendingOff: switches turned off less than SecondPersonOffDelay ago,
	// with the time each one stops being required. Only the platform writes
	// it.
	PendingOff map[string]time.Time `json:"pending_off,omitempty"`
}
