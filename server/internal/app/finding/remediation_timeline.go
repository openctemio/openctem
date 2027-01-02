package finding

import (
	"context"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// maxTimelineText is the most bytes of one fix guidance text in a timeline
// entry: the old and the new text of all four fields stay under
// activity.MaxChangesSize.
const maxTimelineText = 1200

func timelineText(s string) string {
	if len(s) <= maxTimelineText {
		return s
	}
	return strings.ToValidUTF8(s[:maxTimelineText], "") + "…"
}

// guidanceChanges is the old and the new text of every fix guidance field the
// edit changed.
func guidanceChanges(before, after vulnerability.FindingRemediation) map[string]any {
	changes := map[string]any{}
	add := func(field, from, to string) {
		if from != to {
			changes["old_"+field], changes["new_"+field] = timelineText(from), timelineText(to)
		}
	}
	add("preferred_fix", before.PreferredFix, after.PreferredFix)
	add("verification_method", before.VerificationMethod, after.VerificationMethod)
	add("success_criteria", before.SuccessCriteria, after.SuccessCriteria)
	if !slices.Equal(before.AlternativeFixes, after.AlternativeFixes) {
		add("alternative_fixes", strings.Join(before.AlternativeFixes, "\n"), strings.Join(after.AlternativeFixes, "\n"))
	}
	return changes
}

// recordRemediationEdit writes the timeline entry of a person's edit of the
// fix guidance. No change, no entry.
func (s *VulnerabilityService) recordRemediationEdit(ctx context.Context, f *vulnerability.Finding, actorID string, changes map[string]any) {
	if s.activityService == nil || len(changes) == 0 {
		return
	}
	var actor *string
	if actorID != "" {
		actor = &actorID
	}
	if _, err := s.activityService.RecordActivity(ctx, activity.RecordActivityInput{
		TenantID:     f.TenantID().String(),
		FindingID:    f.ID().String(),
		ActivityType: string(vulnerability.ActivityRemediationUpdated),
		ActorID:      actor,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       string(vulnerability.SourceAPI),
	}); err != nil {
		s.logger.Warn("failed to record remediation activity", "error", err)
	}
}
