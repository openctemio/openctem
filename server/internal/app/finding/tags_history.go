package finding

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// TagsChangedBy is who changed a finding's tags: a person (or the program
// acting for them), or an automation.
type TagsChangedBy struct {
	ActorID    string
	WorkflowID string
}

// maxTagsHistoryBytes bounds the tags one history entry names: an entry over
// activity.MaxChangesSize would not be stored at all. The counts stay
// complete, and the audit entry names every tag.
const maxTagsHistoryBytes = 12 * 1024

// recordTagsChange writes a change of tags to the finding's history and to
// the audit log. A write that left the tags as they were writes neither. Best
// effort, as every entry of this service: the change is already saved.
func (s *VulnerabilityService) recordTagsChange(ctx context.Context, f *vulnerability.Finding, before []string, by TagsChangedBy) {
	after := f.Tags()
	added, removed := tagsNotIn(after, before), tagsNotIn(before, after)
	if len(added)+len(removed) == 0 {
		return
	}
	if s.activityService != nil {
		left := maxTagsHistoryBytes
		in := activity.RecordActivityInput{
			TenantID: f.TenantID().String(), FindingID: f.ID().String(),
			ActivityType: string(vulnerability.ActivityMetadataUpdated),
			ActorType:    string(vulnerability.ActorTypeUser), Source: string(vulnerability.SourceAPI),
			Changes: map[string]any{
				"field": "tags", "added": clipTags(added, &left), "removed": clipTags(removed, &left),
				"added_count": len(added), "removed_count": len(removed),
			},
		}
		if by.ActorID != "" {
			in.ActorID = &by.ActorID
		}
		if by.WorkflowID != "" {
			in.ActorType, in.Source = string(vulnerability.ActorTypeSystem), string(vulnerability.SourceAuto)
			in.SourceMetadata = map[string]any{"workflow_id": by.WorkflowID}
		}
		if _, err := s.activityService.RecordActivity(ctx, in); err != nil {
			s.logger.Warn("failed to record tags activity", "finding_id", f.ID().String(), "error", err)
		}
	}
	if s.auditService == nil {
		return
	}
	event := audit.NewSuccessEvent(auditdom.ActionFindingTagsChanged, auditdom.ResourceTypeFinding, f.ID().String()).
		WithResourceName(f.Title()).
		WithMessage("Finding tags changed").
		WithChanges(auditdom.NewChanges().Set("tags", before, after)).
		WithMetadata("asset_id", f.AssetID().String()).
		WithMetadata("actor_kind", actorKind(by.ActorID)).
		WithSeverity(auditdom.SeverityLow)
	if by.WorkflowID != "" {
		event = event.WithMetadata("workflow_id", by.WorkflowID)
	}
	actx := audit.AuditContext{TenantID: f.TenantID().String(), ActorID: by.ActorID}
	if err := s.auditService.LogEvent(ctx, actx, event); err != nil {
		s.logger.Warn("failed to audit finding tags", "finding_id", f.ID().String(), "error", err)
	}
}

// tagsNotIn returns the tags of a that b lacks, in a's order.
func tagsNotIn(a, b []string) []string {
	out := []string{}
	for _, t := range a {
		if !slices.Contains(b, t) {
			out = append(out, t)
		}
	}
	return out
}

// clipTags keeps the first tags that fit in what is left, by their size in
// the stored JSON.
func clipTags(tags []string, left *int) []string {
	for i, t := range tags {
		b, _ := json.Marshal(t)
		if *left -= len(b) + 1; *left < 0 {
			return tags[:i]
		}
	}
	return tags
}
