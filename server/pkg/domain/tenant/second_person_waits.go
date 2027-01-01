package tenant

import "time"

// The waits held by the settings this package stores elsewhere, as the
// second person settings cancel and write them down
// (server/docs/specs/second-person-settings.md).

// CancelFPApproval keeps the false-positive level in force and drops a
// waiting lower one.
func (s *FindingApprovalSettings) CancelFPApproval(now time.Time) bool {
	if s.PendingFPApproval == "" || s.PendingFPApprovalAt == nil || !now.Before(*s.PendingFPApprovalAt) {
		return false
	}
	s.FPApproval = s.EffectiveFPApproval(now)
	s.PendingFPApproval, s.PendingFPApprovalAt = "", nil
	return true
}

// CancelAcceptApproval is CancelFPApproval for risk acceptance.
func (s *FindingApprovalSettings) CancelAcceptApproval(now time.Time) bool {
	if level, _ := s.PendingAcceptApprovalIn(now); level == "" {
		return false
	}
	s.AcceptApproval = s.EffectiveAcceptApproval(now)
	s.PendingAcceptApproval, s.PendingAcceptApprovalAt = "", nil
	return true
}

// SettleApprovals writes down the lower levels whose time has come and
// reports which of the two changed.
func (s *FindingApprovalSettings) SettleApprovals(now time.Time) (fp, accept bool) {
	if s.PendingFPApproval != "" && s.PendingFPApprovalAt != nil && !now.Before(*s.PendingFPApprovalAt) {
		s.FPApproval, s.PendingFPApproval, s.PendingFPApprovalAt = s.PendingFPApproval, "", nil
		fp = true
	}
	if s.PendingAcceptApproval != "" && s.PendingAcceptApprovalAt != nil && !now.Before(*s.PendingAcceptApprovalAt) {
		s.AcceptApproval, s.PendingAcceptApproval, s.PendingAcceptApprovalAt = s.PendingAcceptApproval, "", nil
		accept = true
	}
	return fp, accept
}

// SettleProof writes down a lower proof level whose time has come.
func (s *ClosureSettings) SettleProof(now time.Time) bool {
	if s.PendingProofAt == nil || now.Before(*s.PendingProofAt) {
		return false
	}
	s.ProofToClose, s.PendingProofToClose, s.PendingProofAt = s.PendingProofToClose, "", nil
	return true
}
