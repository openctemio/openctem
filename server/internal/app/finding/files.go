package finding

import (
	"context"
	"errors"
	"fmt"

	attachmentdom "github.com/openctemio/openctem/server/pkg/domain/attachment"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// takesUploadedFiles reports the sources, outside the pentest module, whose
// findings carry files a person uploaded. A scanner finding does not.
func takesUploadedFiles(source vulnerability.FindingSource) bool {
	switch source {
	case vulnerability.FindingSourceManual, vulnerability.FindingSourceBugBounty, vulnerability.FindingSourceRedTeam:
		return true
	}
	return false
}

// AuthorizeFindingFiles decides who reaches the files of a manual, bug bounty
// or red team finding: whoever may see the finding. handled is false for any
// other finding, and for one the organization does not have. For a handled
// finding outside the caller's data scope the error is a not-found error. The
// caller checks the permission to read or to change.
func (s *VulnerabilityService) AuthorizeFindingFiles(ctx context.Context, tenantID, findingID, userID string, isAdmin bool) (bool, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false, shared.ErrNotFound
	}
	fid, err := shared.IDFromString(findingID)
	if err != nil {
		return false, shared.ErrNotFound
	}
	f, err := s.findingRepo.GetByID(ctx, tid, fid)
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("load the finding of an attachment: %w", err)
	}
	if !takesUploadedFiles(f.Source()) {
		return false, nil
	}
	return true, s.assertGenericFindingScope(ctx, tenantID, f, userID, isAdmin)
}

// IsEvidenceNote reports an attachment that stores an evidence note of a
// finding, not a file a person uploaded.
func IsEvidenceNote(att *attachmentdom.Attachment) bool { return isEvidenceNote(att) }
