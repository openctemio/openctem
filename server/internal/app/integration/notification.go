package integration

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/notification/assetnotice"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// =============================================================================
// Interfaces
// =============================================================================

// WebSocketBroadcaster broadcasts messages to WebSocket channels.
type WebSocketBroadcaster interface {
	BroadcastEvent(channel string, data any, tenantID string)
}

// =============================================================================
// Input Types
// =============================================================================

// UpdatePreferencesInput represents input for updating notification preferences.
type UpdatePreferencesInput struct {
	// WorkEmail switches e-mail about the person's own work.
	WorkEmail    *bool
	InAppEnabled *bool    `json:"in_app_enabled"`
	EmailDigest  *string  `json:"email_digest"` // "none", "daily", "weekly"
	MutedTypes   []string `json:"muted_types"`
	MinSeverity  *string  `json:"min_severity"`
	// AutoWatch switches "watch what I take part in" (nil keeps it).
	AutoWatch *bool `json:"auto_watch"`
}

// =============================================================================
// Service
// =============================================================================

// NotificationService handles user notification operations (inbox).
type NotificationService struct {
	repo      notificationdom.Repository
	wsHub     WebSocketBroadcaster
	dataScope *datascope.Enforcer // Layer 2: hide out-of-scope finding/asset notices (nil = off)
	logger    *logger.Logger
}

// SetDataScope wires the Layer 2 data-scope enforcer. Finding and asset
// notifications (whose body carries the finding message or asset name) are
// then shown, counted and pushed only to users whose scope covers the asset.
func (s *NotificationService) SetDataScope(e *datascope.Enforcer) {
	s.dataScope = e
}

// NewNotificationService creates a new NotificationService.
func NewNotificationService(
	repo notificationdom.Repository,
	wsHub WebSocketBroadcaster,
	log *logger.Logger,
) *NotificationService {
	return &NotificationService{
		repo:   repo,
		wsHub:  wsHub,
		logger: log.With("service", "notification"),
	}
}

// =============================================================================
// Notification Listing & Counts
// =============================================================================

// ListNotifications returns paginated notifications visible to the user.
// Group membership is resolved via subquery in the repository, eliminating an extra DB roundtrip.
func (s *NotificationService) ListNotifications(
	ctx context.Context,
	tenantID, userID shared.ID,
	filter notificationdom.ListFilter,
	page pagination.Pagination,
) (pagination.Result[*notificationdom.Notification], error) {
	scope, err := s.readerScope(ctx, tenantID, userID)
	if err != nil {
		return pagination.Result[*notificationdom.Notification]{}, err
	}
	filter.DataScope = scope
	result, err := s.repo.List(ctx, tenantID, userID, filter, page)
	if err != nil {
		s.logger.Error("failed to list notifications", "tenant_id", tenantID, "user_id", userID, "error", err)
		return pagination.Result[*notificationdom.Notification]{}, fmt.Errorf("list notifications: %w", err)
	}
	if result.Data, err = s.narrowAssetSets(ctx, tenantID, scope, result.Data); err != nil {
		s.logger.Error("failed to narrow asset notices", "tenant_id", tenantID, "user_id", userID, "error", err)
		return pagination.Result[*notificationdom.Notification]{}, fmt.Errorf("list notifications: %w", err)
	}

	return result, nil
}

// narrowAssetSets gives a reader with a data scope the notices about several
// assets built from the ones they may see. One with none is left out.
func (s *NotificationService) narrowAssetSets(
	ctx context.Context, tenantID shared.ID, scope *shared.DataScope, items []*notificationdom.Notification,
) ([]*notificationdom.Notification, error) {
	if scope == nil {
		return items, nil
	}
	var ids []notificationdom.ID
	for _, n := range items {
		if n.IsAssetSet() {
			ids = append(ids, n.ID())
		}
	}
	if len(ids) == 0 {
		return items, nil
	}
	visible, err := s.repo.VisibleNoticeAssets(ctx, tenantID, ids, scope)
	if err != nil {
		return nil, err
	}
	out := make([]*notificationdom.Notification, 0, len(items))
	for _, n := range items {
		if n.IsAssetSet() {
			assets := visible[n.ID()]
			if len(assets) == 0 {
				continue
			}
			narrowAssetSet(n, assets)
		}
		out = append(out, n)
	}
	return out, nil
}

// narrowAssetSet rewrites an asset-set notice from the assets one reader may
// see: text, count and, when only one is left, the link.
func narrowAssetSet(n *notificationdom.Notification, assets []notificationdom.NoticeAsset) {
	compose := assetnotice.Compose
	if n.Audience() != notificationdom.AudienceAll {
		compose = assetnotice.ComposeOwned
	}
	t := compose(assets)
	url, resourceID := n.URL(), (*shared.ID)(nil)
	if len(assets) == 1 {
		id := assets[0].AssetID
		resourceID, url = &id, noticeURL("/assets/"+id.String(), n.TenantID())
	}
	n.Narrow(t.Title, t.Body, t.Message, url, resourceID)
}

// GetUnreadCount returns the number of unread notifications for a user.
// Group membership is resolved via subquery in the repository, eliminating an extra DB roundtrip.
func (s *NotificationService) GetUnreadCount(ctx context.Context, tenantID, userID shared.ID) (int, error) {
	scope, err := s.readerScope(ctx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	count, err := s.repo.UnreadCount(ctx, tenantID, userID, scope)
	if err != nil {
		s.logger.Error("failed to get unread count", "tenant_id", tenantID, "user_id", userID, "error", err)
		return 0, fmt.Errorf("get unread count: %w", err)
	}

	return count, nil
}

// readerScope resolves the data scope of the request's caller, who is the
// inbox owner (userID). Fails closed on a resolution error.
func (s *NotificationService) readerScope(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error) {
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	if scope != nil && scope.UserID != userID {
		// The inbox is always the caller's own; never apply someone else's scope.
		return &shared.DataScope{TenantID: tenantID, UserID: userID, Unrestricted: scope.Unrestricted}, nil
	}
	return scope, nil
}

// =============================================================================
// Read Status
// =============================================================================

// MarkAsRead marks a single notification as read for a user.
func (s *NotificationService) MarkAsRead(ctx context.Context, tenantID shared.ID, notificationID notificationdom.ID, userID shared.ID) error {
	if err := s.repo.MarkAsRead(ctx, tenantID, notificationID, userID); err != nil {
		s.logger.Error("failed to mark notification as read", "tenant_id", tenantID, "notification_id", notificationID, "user_id", userID, "error", err)
		return fmt.Errorf("mark as read: %w", err)
	}

	return nil
}

// MarkAllAsRead marks all notifications as read for a user within a tenant.
func (s *NotificationService) MarkAllAsRead(ctx context.Context, tenantID, userID shared.ID) error {
	if err := s.repo.MarkAllAsRead(ctx, tenantID, userID); err != nil {
		s.logger.Error("failed to mark all notifications as read", "tenant_id", tenantID, "user_id", userID, "error", err)
		return fmt.Errorf("mark all as read: %w", err)
	}

	return nil
}

// MarkMatchingAsRead marks as read the unread notifications the user's list
// shows under filter (a severity, a type), in the caller's data scope, and
// returns how many. Notifications the filter leaves out stay unread.
func (s *NotificationService) MarkMatchingAsRead(ctx context.Context, tenantID, userID shared.ID, filter notificationdom.ListFilter) (int64, error) {
	scope, err := s.readerScope(ctx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	filter.DataScope = scope
	n, err := s.repo.MarkMatchingAsRead(ctx, tenantID, userID, filter)
	if err != nil {
		s.logger.Error("failed to mark matching notifications as read", "tenant_id", tenantID, "user_id", userID, "error", err)
		return 0, fmt.Errorf("mark matching as read: %w", err)
	}
	return n, nil
}

// =============================================================================
// Preferences
// =============================================================================

// GetPreferences returns notification preferences for a user.
func (s *NotificationService) GetPreferences(ctx context.Context, tenantID, userID shared.ID) (*notificationdom.Preferences, error) {
	prefs, err := s.repo.GetPreferences(ctx, tenantID, userID)
	if err != nil {
		s.logger.Error("failed to get notification preferences", "tenant_id", tenantID, "user_id", userID, "error", err)
		return nil, fmt.Errorf("get preferences: %w", err)
	}

	return prefs, nil
}

// UpdatePreferences creates or updates notification preferences for a user.
func (s *NotificationService) UpdatePreferences(
	ctx context.Context,
	tenantID, userID shared.ID,
	input UpdatePreferencesInput,
) (*notificationdom.Preferences, error) {
	if err := validatePreferencesInput(input); err != nil {
		return nil, err
	}

	// Build params from input, fetching existing preferences for defaults.
	// Note: This read-modify-write is not wrapped in a transaction. The race window is
	// negligible since only the owning user updates their own preferences.
	existing, err := s.repo.GetPreferences(ctx, tenantID, userID)
	if err != nil {
		s.logger.Error("failed to get existing preferences", "tenant_id", tenantID, "user_id", userID, "error", err)
		return nil, fmt.Errorf("get existing preferences: %w", err)
	}

	params := notificationdom.PreferencesParams{
		InAppEnabled: existing.InAppEnabled(),
		EmailDigest:  existing.EmailDigest(),
		MutedTypes:   existing.MutedTypes(),
		MinSeverity:  existing.MinSeverity(),
	}

	if input.InAppEnabled != nil {
		params.InAppEnabled = *input.InAppEnabled
	}
	if input.EmailDigest != nil {
		params.EmailDigest = *input.EmailDigest
	}
	if input.MutedTypes != nil {
		params.MutedTypes = input.MutedTypes
	}
	if input.MinSeverity != nil {
		params.MinSeverity = *input.MinSeverity
	}
	params.AutoWatch = input.AutoWatch
	params.WorkEmail = input.WorkEmail

	prefs, err := s.repo.UpsertPreferences(ctx, tenantID, userID, params)
	if err != nil {
		s.logger.Error("failed to upsert notification preferences", "tenant_id", tenantID, "user_id", userID, "error", err)
		return nil, fmt.Errorf("upsert preferences: %w", err)
	}

	s.logger.Info("notification preferences updated", "tenant_id", tenantID, "user_id", userID)

	return prefs, nil
}

// =============================================================================
// Notify
// =============================================================================

// Notify creates a notification and pushes it via WebSocket to appropriate channels.
func (s *NotificationService) Notify(ctx context.Context, params notificationdom.NotificationParams) error {
	// Validate required fields.
	if err := validateNotifyParams(params); err != nil {
		return err
	}

	// Sanitize URL to prevent open redirects and path traversal.
	// Only allow clean relative paths (e.g., "/findings/123").
	params.URL = noticeURL(params.URL, params.TenantID)
	params.MergedURL = noticeURL(params.MergedURL, params.TenantID)

	// A message the store would refuse never costs the notice: it is sent
	// with its English title and body only, which the web shows as before.
	if err := params.Message.Validate(); err != nil {
		s.logger.Warn("notification message dropped, English text kept",
			"tenant_id", params.TenantID, "type", params.NotificationType, "error", err)
		params.Message = nil
	}

	n := notificationdom.NewNotification(params)

	if err := s.store(ctx, n); err != nil {
		s.logger.Error("failed to create notification", "tenant_id", params.TenantID, "type", params.NotificationType, "error", err)
		return fmt.Errorf("create notification: %w", err)
	}

	// Push to each recipient's own WebSocket channel.
	s.pushWebSocket(ctx, n)

	s.logger.Info("notification created",
		"notification_id", n.ID(),
		"tenant_id", params.TenantID,
		"type", params.NotificationType,
		"audience", params.Audience,
	)

	return nil
}

// noticeURL keeps a clean relative path ("" for anything else) and names its
// organization in it, so a member of several organizations who opens it while
// another one is selected lands on it (pkg/weblink).
func noticeURL(url string, tenantID shared.ID) string {
	if !strings.HasPrefix(url, "/") || strings.HasPrefix(url, "//") || strings.Contains(url, "..") {
		return ""
	}
	if tenantID.IsZero() {
		return url
	}
	return weblink.WithOrg(url, tenantID.String())
}

// coalescingStore folds a notice into the unread one it repeats
// (postgres.NotificationRepository).
type coalescingStore interface {
	CreateCoalesced(ctx context.Context, n *notificationdom.Notification) (bool, error)
}

// listMergingStore keeps a list across the notices of one person and
// resource (postgres.NotificationRepository).
type listMergingStore interface {
	CreateListMerged(ctx context.Context, n *notificationdom.Notification, merge notificationdom.ListMerge) error
}

// store saves the notification, folding it into the person's unread notice of
// the same type and resource when the caller asked for it and the store can.
func (s *NotificationService) store(ctx context.Context, n *notificationdom.Notification) error {
	if n.ListMerge() != nil {
		if c, ok := s.repo.(listMergingStore); ok {
			return c.CreateListMerged(ctx, n, n.ListMerge())
		}
	}
	if n.Coalesce() {
		if c, ok := s.repo.(coalescingStore); ok {
			_, err := c.CreateCoalesced(ctx, n)
			return err
		}
	}
	return s.repo.Create(ctx, n)
}

// pushWebSocket sends the notification in real time to the users who should
// see it, each on their own user:{tenant}:{user} channel.
//
// It never uses a shared channel. The tenant channel reaches every member of
// the tenant, and a group channel can be watched by people outside the group,
// so a notification addressed to one user or one group sent there was readable
// by everyone else in the tenant. Fanning out per recipient also applies each
// recipient's preferences (in-app off, muted types, minimum severity) to the
// push, the same way the inbox list and unread count apply them.
func (s *NotificationService) pushWebSocket(ctx context.Context, n *notificationdom.Notification) {
	if s.wsHub == nil {
		return
	}
	if n.IsAssetSet() {
		s.pushAssetSet(ctx, n)
		return
	}

	recipients, err := s.repo.ListRecipients(ctx, n)
	if err != nil {
		// The notification is stored; the inbox and badge still pick it up on
		// the next fetch. Only the live push is lost.
		s.logger.Error("failed to resolve notification recipients",
			"tenant_id", n.TenantID(), "notification_id", n.ID(), "error", err)
		return
	}

	s.broadcast(n, recipients)
}

// pushAssetSet pushes a notice about several assets: each group of readers
// gets the text of the assets they may see.
func (s *NotificationService) pushAssetSet(ctx context.Context, n *notificationdom.Notification) {
	viewers, err := s.repo.AssetSetViewers(ctx, n)
	if err != nil {
		s.logger.Error("failed to resolve asset notice viewers",
			"tenant_id", n.TenantID(), "notification_id", n.ID(), "error", err)
		return
	}
	for _, v := range viewers {
		own := *n
		narrowAssetSet(&own, v.Assets)
		s.broadcast(&own, v.UserIDs)
	}
}

func (s *NotificationService) broadcast(n *notificationdom.Notification, recipients []shared.ID) {
	payload := map[string]interface{}{
		"type":     "notification",
		"id":       n.ID().String(),
		"sub_type": n.NotificationType(),
		"title":    n.Title(),
		"body":     n.Body(),
		"severity": n.Severity(),
	}
	if m := n.Message(); m != nil {
		payload["message_code"] = m.Code
		if len(m.Params) > 0 {
			payload["message_params"] = m.Params
		}
	}

	tenantID := n.TenantID().String()
	for _, userID := range recipients {
		s.wsHub.BroadcastEvent(notificationdom.UserChannel(tenantID, userID.String()), payload, tenantID)
	}
}

// =============================================================================
// Cleanup
// =============================================================================

// CleanupOld removes notifications older than the specified retention period.
func (s *NotificationService) CleanupOld(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, fmt.Errorf("%w: retention days must be positive", shared.ErrValidation)
	}

	age := time.Duration(retentionDays) * 24 * time.Hour

	deleted, err := s.repo.DeleteOlderThan(ctx, age)
	if err != nil {
		s.logger.Error("failed to cleanup old notifications", "retention_days", retentionDays, "error", err)
		return 0, fmt.Errorf("cleanup old notifications: %w", err)
	}

	if deleted > 0 {
		s.logger.Info("cleaned up old notifications", "deleted", deleted, "retention_days", retentionDays)
	}

	return deleted, nil
}

// =============================================================================
// Validation Helpers
// =============================================================================

var validEmailDigests = map[string]bool{
	"none":   true,
	"daily":  true,
	"weekly": true,
}

var validSeverities = map[string]bool{
	notificationdom.SeverityCritical: true,
	notificationdom.SeverityHigh:     true,
	notificationdom.SeverityMedium:   true,
	notificationdom.SeverityLow:      true,
	notificationdom.SeverityInfo:     true,
	"":                               true, // allow empty to clear
}

// validAudiences defines the allowed notification audience types.
var validAudiences = map[string]bool{
	notificationdom.AudienceAll:   true,
	notificationdom.AudienceGroup: true,
	notificationdom.AudienceUser:  true,
}

func validateNotifyParams(params notificationdom.NotificationParams) error {
	if params.Title == "" {
		return fmt.Errorf("%w: notification title is required", shared.ErrValidation)
	}
	if len(params.Title) > 500 {
		return fmt.Errorf("%w: notification title exceeds 500 characters", shared.ErrValidation)
	}
	if len(params.Body) > 10000 {
		return fmt.Errorf("%w: notification body exceeds 10000 characters", shared.ErrValidation)
	}
	if !validAudiences[params.Audience] {
		return fmt.Errorf("%w: invalid audience: %s", shared.ErrValidation, params.Audience)
	}
	if (params.Audience == notificationdom.AudienceUser || params.Audience == notificationdom.AudienceGroup) && params.AudienceID == nil {
		return fmt.Errorf("%w: audience_id is required for audience type %s", shared.ErrValidation, params.Audience)
	}
	if params.NotificationType != "" && !notificationdom.IsValidType(params.NotificationType) {
		return fmt.Errorf("%w: invalid notification type: %s", shared.ErrValidation, params.NotificationType)
	}
	if params.Severity != "" && !notificationdom.IsValidSeverity(params.Severity) {
		return fmt.Errorf("%w: invalid severity: %s", shared.ErrValidation, params.Severity)
	}
	return nil
}

func validatePreferencesInput(input UpdatePreferencesInput) error {
	if input.EmailDigest != nil {
		if !validEmailDigests[*input.EmailDigest] {
			return fmt.Errorf("%w: email_digest must be one of: none, daily, weekly", shared.ErrValidation)
		}
	}

	if input.MinSeverity != nil {
		if !validSeverities[*input.MinSeverity] {
			return fmt.Errorf("%w: min_severity must be one of: critical, high, medium, low, info", shared.ErrValidation)
		}
	}

	if input.MutedTypes != nil {
		if len(input.MutedTypes) > 50 {
			return fmt.Errorf("%w: muted_types exceeds maximum of 50", shared.ErrValidation)
		}
		for _, t := range input.MutedTypes {
			if !notificationdom.IsValidType(t) {
				return fmt.Errorf("%w: invalid notification type in muted_types: %s", shared.ErrValidation, t)
			}
		}
	}

	return nil
}
