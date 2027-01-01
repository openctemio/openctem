// Package activity provides the application service that records, queries,
// and aggregates user-facing activity events (asset created, finding
// reopened, scan triggered, etc). The service is the orchestration layer
// over pkg/domain/activity entities + a repository implementation.
package activity

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// userCacheEntry stores cached user info with expiration.
type userCacheEntry struct {
	name      string
	expiresAt time.Time
}

// userCache is a simple in-memory cache for user lookups.
// This reduces N+1 queries when broadcasting multiple activities.
type userCache struct {
	entries sync.Map
	ttl     time.Duration
}

// newUserCache creates a new user cache with the given TTL.
func newUserCache(ttl time.Duration) *userCache {
	return &userCache{ttl: ttl}
}

// get retrieves user info from cache if available and not expired.
func (c *userCache) get(id shared.ID) (name string, found bool) {
	if v, ok := c.entries.Load(id.String()); ok {
		entry := v.(userCacheEntry)
		if time.Now().Before(entry.expiresAt) {
			return entry.name, true
		}
		// Expired, delete it
		c.entries.Delete(id.String())
	}
	return "", false
}

// set stores user info in cache.
func (c *userCache) set(id shared.ID, name string) {
	c.entries.Store(id.String(), userCacheEntry{
		name:      name,
		expiresAt: time.Now().Add(c.ttl),
	})
}

// ActivityBroadcaster broadcasts activity events for real-time updates.
// This interface allows decoupling from the WebSocket implementation.
type ActivityBroadcaster interface {
	// BroadcastActivity sends an activity event to subscribers.
	// channel: the channel to broadcast to (e.g., "finding:{id}")
	// data: the activity data to broadcast
	// tenantID: tenant isolation for the broadcast
	BroadcastActivity(channel string, data any, tenantID string)
}

// FindingActivityService handles finding activity operations.
// Activities are APPEND-ONLY - once created, they should never be modified or deleted.
type FindingActivityService struct {
	activityRepo vulnerability.FindingActivityRepository
	findingRepo  vulnerability.FindingRepository
	userRepo     user.Repository     // For enriching actor info in broadcasts
	userCache    *userCache          // Cache user lookups to reduce N+1 queries
	broadcaster  ActivityBroadcaster // For real-time WebSocket updates
	logger       *logger.Logger
}

// userCacheTTL is how long to cache user info for broadcasts.
// 5 minutes is reasonable - balances freshness vs performance.
const userCacheTTL = 5 * time.Minute

// NewFindingActivityService creates a new FindingActivityService.
func NewFindingActivityService(
	activityRepo vulnerability.FindingActivityRepository,
	findingRepo vulnerability.FindingRepository,
	log *logger.Logger,
) *FindingActivityService {
	return &FindingActivityService{
		activityRepo: activityRepo,
		findingRepo:  findingRepo,
		userCache:    newUserCache(userCacheTTL),
		logger:       log.With("service", "finding_activity"),
	}
}

// SetBroadcaster sets the activity broadcaster for real-time WebSocket updates.
// This is optional - if not set, real-time updates are disabled.
func (s *FindingActivityService) SetBroadcaster(broadcaster ActivityBroadcaster) {
	s.broadcaster = broadcaster
}

// SetUserRepo sets the user repository for enriching actor info in broadcasts.
// This is optional - if not set, actor names won't be included in real-time updates.
func (s *FindingActivityService) SetUserRepo(repo user.Repository) {
	s.userRepo = repo
}

// RecordActivityInput represents the input for recording an activity.
type RecordActivityInput struct {
	TenantID       string         `validate:"required,uuid"`
	FindingID      string         `validate:"required,uuid"`
	ActivityType   string         `validate:"required"`
	ActorID        *string        `validate:"omitempty,uuid"`
	ActorType      string         `validate:"required"`
	Changes        map[string]any `validate:"required"`
	Source         string
	SourceMetadata map[string]any
}

// MaxChangesSize is the maximum allowed size for the changes JSONB field (15KB).
// Increased to support longer comments (up to 10000 chars) for technical discussions.
const MaxChangesSize = 15 * 1024

// RecordActivity creates a new activity record for a finding.
// This is the primary method for recording any finding lifecycle event.
// Security: Changes field is limited to MaxChangesSize to prevent DoS attacks.
func (s *FindingActivityService) RecordActivity(ctx context.Context, input RecordActivityInput) (*vulnerability.FindingActivity, error) {
	s.logger.Debug("recording activity",
		"finding_id", input.FindingID,
		"activity_type", input.ActivityType,
		"actor_type", input.ActorType,
	)

	// Security: Validate changes size to prevent DoS
	if input.Changes != nil {
		changesJSON, _ := json.Marshal(input.Changes)
		if len(changesJSON) > MaxChangesSize {
			return nil, fmt.Errorf("%w: changes exceed maximum size of %d bytes", shared.ErrValidation, MaxChangesSize)
		}
	}

	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}

	findingID, err := shared.IDFromString(input.FindingID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid finding id format", shared.ErrValidation)
	}

	var actorID *shared.ID
	if input.ActorID != nil && *input.ActorID != "" {
		id, err := shared.IDFromString(*input.ActorID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid actor id format", shared.ErrValidation)
		}
		actorID = &id
	}

	activityType := vulnerability.ActivityType(input.ActivityType)
	actorType := vulnerability.ActorType(input.ActorType)
	source := vulnerability.ActivitySource(input.Source)

	activity, err := vulnerability.NewFindingActivity(
		tenantID,
		findingID,
		activityType,
		actorID,
		actorType,
		input.Changes,
		source,
		input.SourceMetadata,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create activity: %w", err)
	}

	if err := s.activityRepo.Create(ctx, activity); err != nil {
		return nil, fmt.Errorf("failed to persist activity: %w", err)
	}

	s.logger.Info("activity recorded",
		"activity_id", activity.ID().String(),
		"finding_id", input.FindingID,
		"type", input.ActivityType,
	)

	// Broadcast real-time event via WebSocket
	if s.broadcaster != nil {
		s.broadcastActivityEvent(ctx, activity)
	}

	return activity, nil
}

// RecordStatusChange is a convenience method for recording status changes.
func (s *FindingActivityService) RecordStatusChange(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	oldStatus, newStatus string,
	reason string,
	source string,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"old_status": oldStatus,
		"new_status": newStatus,
	}
	if reason != "" {
		changes["reason"] = reason
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityStatusChanged),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// LifecycleMove is a person's or a delegated actor's status move as the
// timeline keeps it: the canonical statuses, the organization sub-statuses,
// the lifecycle version and transition that decided it, and the inputs the
// lifecycle asked for (RFC-110).
type LifecycleMove struct {
	TenantID, FindingID        string
	ActorID                    *string
	OldStatus, NewStatus       string
	OldSubStatus, NewSubStatus *shared.ID
	Reason, Source             string
	LifecycleVersion           string
	Transition                 string
	Fields                     map[string]string
}

// RecordLifecycleMove records a status or sub-status move.
func (s *FindingActivityService) RecordLifecycleMove(ctx context.Context, m LifecycleMove) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"old_status": m.OldStatus,
		"new_status": m.NewStatus,
	}
	if m.Reason != "" {
		changes["reason"] = m.Reason
	}
	if m.OldSubStatus != nil || m.NewSubStatus != nil {
		changes["old_sub_status_id"] = idOrNil(m.OldSubStatus)
		changes["new_sub_status_id"] = idOrNil(m.NewSubStatus)
	}
	if m.LifecycleVersion != "" {
		changes["lifecycle_version"] = m.LifecycleVersion
	}
	if m.Transition != "" {
		changes["transition"] = m.Transition
	}
	if len(m.Fields) > 0 {
		changes["fields"] = m.Fields
	}
	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     m.TenantID,
		FindingID:    m.FindingID,
		ActivityType: string(vulnerability.ActivityStatusChanged),
		ActorID:      m.ActorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       m.Source,
	})
}

func idOrNil(id *shared.ID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// RecordIntegrationStatusChange records a status change made by an
// integration (a Jira or GitHub webhook): actor type integration, source
// webhook, with the integration and the ticket reference, so the history
// never shows an actorless change.
func (s *FindingActivityService) RecordIntegrationStatusChange(
	ctx context.Context,
	tenantID, findingID shared.ID,
	oldStatus, newStatus, integration, ref string,
) error {
	_, err := s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID.String(),
		FindingID:    findingID.String(),
		ActivityType: string(vulnerability.ActivityStatusChanged),
		ActorType:    string(vulnerability.ActorTypeIntegration),
		Changes: map[string]any{
			"old_status": oldStatus,
			"new_status": newStatus,
			"reason":     "synced from " + integration + " " + ref,
		},
		Source:         string(vulnerability.SourceWebhook),
		SourceMetadata: map[string]any{"integration": integration, "ticket": ref},
	})
	return err
}

// RecordTicketIssueDeleted records that the finding's tracker issue was
// deleted in the tracker and its link kept as deleted (found by the webhook
// or the daily check). Actor type integration; the finding's status is not
// changed.
func (s *FindingActivityService) RecordTicketIssueDeleted(ctx context.Context, tenantID, findingID shared.ID, integration, ref, how string) error {
	_, err := s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID.String(),
		FindingID:    findingID.String(),
		ActivityType: string(vulnerability.ActivityUnlinked),
		ActorType:    string(vulnerability.ActorTypeIntegration),
		Changes: map[string]any{
			"ticket_key": ref,
			"reason":     "issue_deleted",
			"found_by":   how,
		},
		Source:         string(vulnerability.SourceWebhook),
		SourceMetadata: map[string]any{"integration": integration, "ticket": ref},
	})
	return err
}

// RecordSeverityChange is a convenience method for recording severity changes.
func (s *FindingActivityService) RecordSeverityChange(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	oldSeverity, newSeverity string,
	source string,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"old_severity": oldSeverity,
		"new_severity": newSeverity,
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivitySeverityChanged),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// RecordAssignment is a convenience method for recording assignment changes.
func (s *FindingActivityService) RecordAssignment(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	assigneeID, assigneeName string,
	source string,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"assignee_id":   assigneeID,
		"assignee_name": vulnerability.ShownPersonName(assigneeName),
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityAssigned),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// RecordUnassignment is a convenience method for recording unassignment.
func (s *FindingActivityService) RecordUnassignment(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	previousAssigneeName string,
	source string,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"previous_assignee_name": previousAssigneeName,
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityUnassigned),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// RecordCommentAdded is a convenience method for recording comment additions.
// content is the full comment text, stored for display in activity feed.
func (s *FindingActivityService) RecordCommentAdded(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	commentID, content string,
	source string,
) (*vulnerability.FindingActivity, error) {
	return s.recordCommentAdded(ctx, tenantID, findingID, actorID, commentID, content, source, nil)
}

// RecordCommentInput is a new comment for the activity feed.
type RecordCommentInput struct {
	TenantID, FindingID string
	ActorID             *string
	CommentID, Content  string
	Source              string
	// IsInternal: organization-only (never sent to integrations).
	IsInternal bool
	// Visibility on a pentest finding ("team" or "client"); a campaign
	// client's activity feed shows only comment activity marked "client".
	Visibility string
	// ClientName names the AI client of a comment written through MCP.
	ClientName string
}

// RecordComment records a comment_added activity with the comment's
// visibility and provenance in its changes (is_internal, visibility,
// client_name).
func (s *FindingActivityService) RecordComment(ctx context.Context, in RecordCommentInput) (*vulnerability.FindingActivity, error) {
	extra := map[string]any{"is_internal": in.IsInternal}
	if in.Visibility != "" {
		extra["visibility"] = in.Visibility
	}
	if in.ClientName != "" {
		extra["client_name"] = in.ClientName
	}
	return s.recordCommentAdded(ctx, in.TenantID, in.FindingID, in.ActorID, in.CommentID, in.Content, in.Source, extra)
}

func (s *FindingActivityService) recordCommentAdded(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	commentID, content string,
	source string,
	extra map[string]any,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"comment_id": commentID,
	}
	for k, v := range extra {
		changes[k] = v
	}
	if content != "" {
		// Store full content for display in activity feed
		changes["content"] = content
		// Also store truncated preview for list views
		preview := content
		if len(preview) > 100 {
			preview = preview[:100] + "..."
		}
		changes["preview"] = preview
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityCommentAdded),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// RecordCommentUpdated is a convenience method for recording comment updates.
func (s *FindingActivityService) RecordCommentUpdated(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	commentID string,
	source string,
	extra ...map[string]any,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"comment_id": commentID,
	}
	for _, e := range extra {
		for k, v := range e {
			changes[k] = v
		}
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityCommentUpdated),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// RecordCommentDeleted is a convenience method for recording comment deletions.
func (s *FindingActivityService) RecordCommentDeleted(
	ctx context.Context,
	tenantID, findingID string,
	actorID *string,
	commentID string,
	source string,
	extra ...map[string]any,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"comment_id": commentID,
	}
	for _, e := range extra {
		for k, v := range e {
			changes[k] = v
		}
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:     tenantID,
		FindingID:    findingID,
		ActivityType: string(vulnerability.ActivityCommentDeleted),
		ActorID:      actorID,
		ActorType:    string(vulnerability.ActorTypeUser),
		Changes:      changes,
		Source:       source,
	})
}

// DeletedCommentIDs reports which of the given comment ids have a
// comment_deleted entry on the finding. The feed uses it to show a
// placeholder instead of the text of a deleted comment (the original and
// revision entries are never removed or rewritten).
func (s *FindingActivityService) DeletedCommentIDs(ctx context.Context, tenantID, findingID string, commentIDs []string) (map[string]bool, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	parsedFindingID, err := shared.IDFromString(findingID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid finding id format", shared.ErrValidation)
	}
	return s.activityRepo.DeletedCommentIDs(ctx, parsedTenantID, parsedFindingID, commentIDs)
}

// RecordScanDetected is a convenience method for recording scan detections.
func (s *FindingActivityService) RecordScanDetected(
	ctx context.Context,
	tenantID, findingID string,
	scanID, scanner, scanType string,
	sourceMetadata map[string]any,
) (*vulnerability.FindingActivity, error) {
	changes := map[string]any{
		"scan_id":   scanID,
		"scanner":   scanner,
		"scan_type": scanType,
	}

	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:       tenantID,
		FindingID:      findingID,
		ActivityType:   string(vulnerability.ActivityScanDetected),
		ActorID:        nil,
		ActorType:      string(vulnerability.ActorTypeScanner),
		Changes:        changes,
		Source:         string(vulnerability.SourceCI),
		SourceMetadata: sourceMetadata,
	})
}

// RecordCreated records that a finding was created.
func (s *FindingActivityService) RecordCreated(
	ctx context.Context,
	tenantID, findingID string,
	source string,
	sourceMetadata map[string]any,
) (*vulnerability.FindingActivity, error) {
	return s.RecordActivity(ctx, RecordActivityInput{
		TenantID:       tenantID,
		FindingID:      findingID,
		ActivityType:   string(vulnerability.ActivityCreated),
		ActorID:        nil,
		ActorType:      string(vulnerability.ActorTypeSystem),
		Changes:        map[string]any{},
		Source:         source,
		SourceMetadata: sourceMetadata,
	})
}

// ListActivitiesInput represents the input for listing activities.
type ListActivitiesInput struct {
	TenantID      string   `validate:"required,uuid"` // Security: Required for tenant isolation
	FindingID     string   `validate:"required,uuid"`
	ActivityTypes []string `validate:"omitempty"`
	Page          int      `validate:"gte=0"`
	PageSize      int      `validate:"gte=1,lte=100"`
	// ClientView: the caller is a pentest campaign client (see
	// vulnerability.FindingActivityFilter.ClientView).
	ClientView bool
	// Via: any (any AI agent) or the id of a label (that agent or key).
	Via string `validate:"omitempty,max=36"`
}

// ListActivities retrieves activities for a finding with pagination.
// Security: TenantID is required to ensure tenant isolation.
func (s *FindingActivityService) ListActivities(ctx context.Context, input ListActivitiesInput) (pagination.Result[*vulnerability.FindingActivity], error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}

	findingID, err := shared.IDFromString(input.FindingID)
	if err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("%w: invalid finding id format", shared.ErrValidation)
	}

	filter := vulnerability.NewFindingActivityFilter()
	if len(input.ActivityTypes) > 0 {
		actTypes := make([]vulnerability.ActivityType, len(input.ActivityTypes))
		for i, t := range input.ActivityTypes {
			actTypes[i] = vulnerability.ActivityType(t)
		}
		filter = filter.WithActivityTypes(actTypes...)
	}

	filter.ClientView = input.ClientView
	if filter.Via, err = vialabel.ParseFilter(input.Via); err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, err
	}
	page := pagination.New(input.Page, input.PageSize)

	// Security: Pass tenantID to ensure tenant isolation at repository level
	return s.activityRepo.ListByFinding(ctx, findingID, tenantID, filter, page)
}

// CountActivities counts activities for a finding.
// Security: tenantID is required to ensure tenant isolation.
func (s *FindingActivityService) CountActivities(ctx context.Context, tenantID, findingID string, filter vulnerability.FindingActivityFilter) (int64, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}

	fid, err := shared.IDFromString(findingID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid finding id format", shared.ErrValidation)
	}

	return s.activityRepo.CountByFinding(ctx, fid, tid, filter)
}

// resolveActorInfo looks up the actor's name from cache or database.
func (s *FindingActivityService) resolveActorInfo(ctx context.Context, actorID *shared.ID) (*string, string) {
	if actorID == nil {
		return nil, ""
	}

	id := *actorID
	str := id.String()
	var name string

	if s.userCache != nil {
		name, _ = s.userCache.get(id)
	}

	if name == "" && s.userRepo != nil {
		if u, err := s.userRepo.GetByID(ctx, id); err == nil && u != nil {
			name = u.Name()
			if s.userCache != nil {
				s.userCache.set(id, name)
			}
		}
	}

	return &str, vulnerability.ShownPersonName(name)
}

// BroadcastCommentReactionsUpdated tells subscribers of finding:{id} that a
// comment's reactions changed. The event names the comment only (no user
// data); clients refetch the comment's reactions. A no-op when real-time
// updates are not wired.
func (s *FindingActivityService) BroadcastCommentReactionsUpdated(tenantID, findingID, commentID shared.ID) {
	if s == nil || s.broadcaster == nil {
		return
	}
	event := map[string]any{
		"type":       "reactions_updated",
		"comment_id": commentID.String(),
		"finding_id": findingID.String(),
	}
	s.broadcaster.BroadcastActivity(fmt.Sprintf("finding:%s", findingID.String()), event, tenantID.String())
}

// ShownChanges are the details of an activity as they may be shown, in an answer
// and in a live event. No address of a person is shown, whatever an older entry
// recorded. The reason of a retest quotes what a tool reported, so it is masked
// like evidence. The stored entry keeps both.
func ShownChanges(a *vulnerability.FindingActivity) map[string]any {
	changes := maps.Clone(a.Changes())
	delete(changes, "assignee_email")
	if name, ok := changes["assignee_name"].(string); ok {
		changes["assignee_name"] = vulnerability.ShownPersonName(name)
	}
	if reason, ok := changes["reason"].(string); ok && a.ActivityType() == vulnerability.ActivityRetestCompleted {
		changes["reason"] = evidence.ShownText(reason)
	}
	return changes
}

// broadcastActivityEvent sends a real-time WebSocket event for a finding activity.
func (s *FindingActivityService) broadcastActivityEvent(ctx context.Context, activity *vulnerability.FindingActivity) {
	actorIDStr, actorName := s.resolveActorInfo(ctx, activity.ActorID())

	event := map[string]any{
		"type": "activity_created",
		"activity": map[string]any{
			"id":            activity.ID().String(),
			"finding_id":    activity.FindingID().String(),
			"tenant_id":     activity.TenantID().String(),
			"activity_type": string(activity.ActivityType()),
			"actor_id":      actorIDStr,
			"actor_type":    string(activity.ActorType()),
			"actor_name":    actorName,
			"changes":       ShownChanges(activity),
			"source":        string(activity.Source()),
			"created_at":    activity.CreatedAt().Format("2006-01-02T15:04:05.000Z"),
		},
	}

	channel := fmt.Sprintf("finding:%s", activity.FindingID().String())
	s.broadcaster.BroadcastActivity(channel, event, activity.TenantID().String())
}
