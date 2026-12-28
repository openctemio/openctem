package finding

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/activity"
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

// authorizeFindingView is the one answer to "may this caller see this
// finding", for the finding itself and for its files.
func (s *VulnerabilityService) authorizeFindingView(ctx context.Context, tenantID string, f *vulnerability.Finding, userID string, isAdmin bool) error {
	if !isPentest(f) {
		return s.assertGenericFindingScope(ctx, tenantID, f, userID, isAdmin)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return shared.ErrNotFound
	}
	_, err = s.resolvePentestViewer(ctx, tid, f, userID, isAdmin)
	return err
}

// AuthorizeFindingFiles decides who reaches the files of a manual, bug bounty
// or red team finding: whoever may see the finding. handled is false for any
// other finding, and for one the organization does not have. For a handled
// finding outside the caller's data scope the error is a not-found error. The
// caller checks the permission to read or to change.
//
// SECURITY: a change takes what an evidence note takes (the asset in scope), not
// what opens the finding: being its assignee reads the files only.
func (s *VulnerabilityService) AuthorizeFindingFiles(ctx context.Context, tenantID, findingID, userID string, isAdmin, write bool) (bool, error) {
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
	if write {
		return true, s.assertFindingScope(ctx, f)
	}
	return true, s.authorizeFindingView(ctx, tenantID, f, userID, isAdmin)
}

// RecordFileRemoved writes the removal of an uploaded file on the timeline of
// a manual, bug bounty or red team finding.
func (s *VulnerabilityService) RecordFileRemoved(ctx context.Context, tenantID, findingID, userID, filename string) error {
	if s.activityService == nil {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return shared.ErrNotFound
	}
	fid, err := shared.IDFromString(findingID)
	if err != nil {
		return shared.ErrNotFound
	}
	f, err := s.findingRepo.GetByID(ctx, tid, fid)
	if err != nil {
		return fmt.Errorf("load the finding of a removed file: %w", err)
	}
	if !takesUploadedFiles(f.Source()) {
		return nil
	}
	_, err = s.activityService.RecordActivity(ctx, activity.RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityMetadataUpdated),
		ActorID:      &userID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      map[string]any{"removed_file": filename},
		Source:       string(vulnerability.SourceAPI),
	})
	return err
}

// IsEvidenceNote reports an attachment that stores an evidence note of a
// finding, not a file a person uploaded.
func IsEvidenceNote(att *attachmentdom.Attachment) bool { return isEvidenceNote(att) }
