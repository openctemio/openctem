// Package notification provides public types and helpers reusable across the codebase.
package notification

import (
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// ID is the unique identifier for a notification.
type ID = shared.ID

// ParseID parses a string into a notification ID.
func ParseID(s string) (ID, error) {
	return shared.IDFromString(s)
}

// Audience constants
const (
	AudienceAll   = "all"
	AudienceGroup = "group"
	AudienceUser  = "user"
)

// Severity constants
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Notification types
const (
	TypeFindingNew               = "finding_new"
	TypeFindingAssigned          = "finding_assigned"
	TypeFindingStatusChange      = "finding_status_change"
	TypeFindingComment           = "finding_comment"
	TypeFindingMention           = "finding_mention"
	TypeScanStarted              = "scan_started"
	TypeScanCompleted            = "scan_completed"
	TypeScanFailed               = "scan_failed"
	TypeAssetDiscovered          = "asset_discovered"
	TypeMemberInvited            = "member_invited"
	TypeMemberJoined             = "member_joined"
	TypeRoleChanged              = "role_changed"
	TypeCampaignMemberAdded      = "campaign_member_added"
	TypeCampaignMemberRemoved    = "campaign_member_removed"
	TypeCampaignMemberRoleChange = "campaign_member_role_change"
	// TypeCampaignStatusChange tells campaign members that the campaign
	// moved to another phase (testing, reporting, remediation, ...).
	TypeCampaignStatusChange = "campaign_status_change"
	TypeSLABreach            = "sla_breach"
	TypeSystemAlert          = "system_alert"
	// TypeSSOChangePending tells an organization owner that a platform
	// administrator proposed an SSO change that waits for their approval.
	TypeSSOChangePending = "sso_change_pending"
	// TypeSSOConnectionChanged tells an organization owner that a sign-in
	// connection was added, changed, turned on or off, or removed.
	TypeSSOConnectionChanged = "sso_connection_changed"
	// TypeMemberLifecycle tells administrators that a member lifecycle action
	// needs them: a disable paused schedules, or a deprovisioned member still
	// owns work to reassign.
	TypeMemberLifecycle = "member_lifecycle"
	// TypeCISecurity tells administrators about a CI gate security event
	// (break-glass created or used).
	TypeCISecurity = "ci_security"
	// TypeSensorSecurity tells administrators about a change to which
	// sensors may act for the organization: a sensor paired or re-paired, a
	// grant widened, a sensor promoted (RFC-052).
	TypeSensorSecurity = "sensor_security"
	// TypeScopeChange tells administrators that the organization's scope
	// grew, or that a scope entry waits for their approval (RFC-054).
	TypeScopeChange = "scope_change"
	// TypeScanWindowOverride tells administrators that scan windows were
	// overridden (RFC-067).
	TypeScanWindowOverride = "scan_window_override"
	// TypeScanApproval tells approvers that a scan waits for their approval,
	// and requesters that it was approved or rejected (RFC-073).
	TypeScanApproval = "scan_approval"
	// TypeAttackSurfaceDigest is the weekly "what changed" digest of the
	// attack surface, sent to administrators (RFC-080).
	TypeAttackSurfaceDigest = "attack_surface_digest"
	// TypeCoverageGap tells administrators that assets went without a
	// capability their type needs (RFC-093).
	TypeCoverageGap = "coverage_gap"
	// TypeFindingApproval tells the members who may approve it that a
	// finding false-positive or accepted-risk request waits for a decision.
	TypeFindingApproval = "finding_approval"
	// TypeMCPAccessRequest tells administrators that a member asks to
	// connect an AI application the organization has not approved, and
	// the requester how it was decided.
	TypeMCPAccessRequest = "mcp_access_request"
	// TypeFindingApprovalDigest is the daily digest of finding requests
	// waiting for an approver (muting it opts out of the digest, in-app and
	// email).
	TypeFindingApprovalDigest = "finding_approval_digest"
	// TypeEmergingThreat tells administrators that an urgent emerging-threat
	// alert affects the organization (RFC-117).
	TypeEmergingThreat = "emerging_threat"
	// TypeEmergingThreatDigest is the daily emerging-threat digest (muting
	// it opts out of the digest, in-app and email).
	TypeEmergingThreatDigest = "emerging_threat_digest"
	// TypeOwnerConfirmation asks the owner of a key asset to confirm they
	// still own it, and tells owners and administrators when a person says
	// an asset is not theirs (docs/architecture/owner-confirmation.md).
	TypeOwnerConfirmation = "owner_confirmation"
	// TypeAIAgentWork tells a person what became of the findings they gave to an
	// AI agent (docs/specs/agent-work.md).
	TypeAIAgentWork = "agent_work"
)

// Notification represents an in-app notification.
type Notification struct {
	id               ID
	tenantID         shared.ID
	audience         string
	audienceID       *shared.ID
	notificationType string
	title            string
	body             string
	severity         string
	resourceType     string
	resourceID       *shared.ID
	url              string
	actorID          *shared.ID
	createdAt        time.Time
	isRead           bool // computed field, not stored directly
	reason           string
	count            int // events this notice stands for (1 unless coalesced)
	coalesce         bool
	listMerge        ListMerge
	mergeWindow      time.Duration
	mergedURL        string
	message          *Message // code + values of title and body; nil on older rows
	assets           []AssetLink
}

// NotificationParams contains parameters for creating a new notification.
type NotificationParams struct {
	TenantID         shared.ID
	Audience         string
	AudienceID       *shared.ID
	NotificationType string
	Title            string
	Body             string
	// Message is the language-neutral form of Title and Body (a code and
	// typed values) that the web renders in the reader's language. Title and
	// Body stay the English text for e-mail, chat and webhooks.
	Message      *Message
	Severity     string
	ResourceType string
	ResourceID   *shared.ID
	URL          string
	// Assets are the assets a notice about several of them stands for
	// (IsAssetSet), so each reader gets a text built from those they may see.
	Assets  []AssetLink
	ActorID *shared.ID
	// Reason says why the person got it (ReasonAssigned, ReasonWatching, ...);
	// empty for notices that are not about a person's role.
	Reason string
	// Coalesce folds the notice into the person's unread notice of the same
	// type and resource sent within CoalesceWindow, instead of adding a row.
	// Only for an audience of one user.
	Coalesce bool
	// ListMerge, for an audience of one user with a ResourceID, folds the
	// notice into the person's unread notice of the same type and resource
	// sent within CoalesceWindow by merging the two messages (a list of
	// entries) instead of replacing the older one; otherwise the notice is
	// stored as it is. It must be a pure function: the store may call it
	// while it holds a lock.
	ListMerge ListMerge
	// MergeWindow is how old the unread notice of a ListMerge may be; 0 is
	// CoalesceWindow.
	MergeWindow time.Duration
	// MergedURL is where a merged notice leads, when that is not URL.
	MergedURL string
}

// ListMerge merges the message of a new notice (incoming) into the stored
// one (existing) and returns the merged message with its English title and
// body.
type ListMerge func(existing, incoming *Message) (merged *Message, title, body string, err error)

// Reasons a person gets a notification about a work item (RFC-120).
const (
	ReasonAssigned = "assigned" // they are the assignee
	ReasonWatching = "watching" // they watch the item
	ReasonApproval = "approval" // they asked for or decided an approval
)

// CoalesceWindow is how long a new event on one item is folded into the
// unread notice the person already has.
const CoalesceWindow = 10 * time.Minute

// defaultSeverity is used when a caller does not set one. The severity column
// has a CHECK constraint and the INSERT writes the value verbatim, so an empty
// severity was rejected and the notification silently dropped.
const defaultSeverity = "info"

// NewNotification creates a new notification. What it says can quote code or a
// scanner (the message of a finding), so the secrets in it are hidden here, once
// for every sender.
func NewNotification(params NotificationParams) *Notification {
	if params.Severity == "" {
		params.Severity = defaultSeverity
	}
	return &Notification{
		id:               shared.NewID(),
		tenantID:         params.TenantID,
		audience:         params.Audience,
		audienceID:       params.AudienceID,
		notificationType: params.NotificationType,
		title:            safetext.RedactSecrets(params.Title),
		body:             safetext.RedactSecrets(params.Body),
		severity:         params.Severity,
		resourceType:     params.ResourceType,
		resourceID:       params.ResourceID,
		url:              params.URL,
		actorID:          params.ActorID,
		createdAt:        time.Now().UTC(), // the server's emission time; the store clamps it to the database clock
		reason:           params.Reason,
		count:            1,
		coalesce:         params.Coalesce && params.Audience == AudienceUser,
		listMerge:        listMergeFor(params),
		mergeWindow:      params.MergeWindow,
		mergedURL:        params.MergedURL,
		message:          params.Message.withoutSecrets(),
		assets:           params.Assets,
	}
}

// Reconstitute recreates a notification from persistence.
func Reconstitute(
	id ID,
	tenantID shared.ID,
	audience string,
	audienceID *shared.ID,
	notificationType string,
	title string,
	body string,
	severity string,
	resourceType string,
	resourceID *shared.ID,
	url string,
	actorID *shared.ID,
	createdAt time.Time,
	isRead bool,
) *Notification {
	return &Notification{
		id:               id,
		tenantID:         tenantID,
		audience:         audience,
		audienceID:       audienceID,
		notificationType: notificationType,
		title:            title,
		body:             body,
		severity:         severity,
		resourceType:     resourceType,
		resourceID:       resourceID,
		url:              url,
		actorID:          actorID,
		createdAt:        createdAt,
		isRead:           isRead,
	}
}

// Getters
func (n *Notification) ID() ID                   { return n.id }
func (n *Notification) TenantID() shared.ID      { return n.tenantID }
func (n *Notification) Audience() string         { return n.audience }
func (n *Notification) AudienceID() *shared.ID   { return n.audienceID }
func (n *Notification) NotificationType() string { return n.notificationType }
func (n *Notification) Title() string            { return n.title }
func (n *Notification) Body() string             { return n.body }
func (n *Notification) Severity() string         { return n.severity }
func (n *Notification) ResourceType() string     { return n.resourceType }
func (n *Notification) ResourceID() *shared.ID   { return n.resourceID }
func (n *Notification) URL() string              { return n.url }
func (n *Notification) ActorID() *shared.ID      { return n.actorID }
func (n *Notification) CreatedAt() time.Time     { return n.createdAt }
func (n *Notification) IsRead() bool             { return n.isRead }

// Reason is why the person got the notice (empty when it is not about a role).
func (n *Notification) Reason() string { return n.reason }

// Count is how many events the notice stands for (1 unless coalesced).
func (n *Notification) Count() int {
	if n.count < 1 {
		return 1
	}
	return n.count
}

// Message is the code and values of the notice's text (nil when it has none).
func (n *Notification) Message() *Message { return n.message }

// Assets are the assets an asset-set notice stands for (set before it is
// stored; not read back).
func (n *Notification) Assets() []AssetLink { return n.assets }

// IsAssetSet reports whether the notice stands for a list of assets.
func (n *Notification) IsAssetSet() bool {
	return IsAssetSet(n.notificationType, n.resourceType, n.resourceID)
}

// Narrow replaces what the notice says with what one reader may see. A nil
// resourceID keeps it an asset set.
func (n *Notification) Narrow(title, body string, m *Message, url string, resourceID *shared.ID) {
	n.title, n.body, n.message, n.url, n.resourceID = title, body, m, url, resourceID
}

// SetMessage sets the message read from persistence.
func (n *Notification) SetMessage(m *Message) { n.message = m }

// listMergeFor keeps ListMerge only where it can apply: one person and a
// resource to key on.
func listMergeFor(p NotificationParams) ListMerge {
	if p.Audience != AudienceUser || p.AudienceID == nil || p.ResourceID == nil {
		return nil
	}
	return p.ListMerge
}

// ListMerge is the merge function of a notice that keeps a list (nil: none).
func (n *Notification) ListMerge() ListMerge { return n.listMerge }

// ApplyMerge sets the text of the stored notice the new one was merged into,
// so the live push shows what the person sees.
func (n *Notification) ApplyMerge(title, body string, m *Message) {
	n.title, n.body, n.message = title, body, m
	if n.mergedURL != "" {
		n.url = n.mergedURL
	}
}

// MergeWindow is how old an unread notice may be to take this one in.
func (n *Notification) MergeWindow() time.Duration {
	if n.mergeWindow > 0 {
		return n.mergeWindow
	}
	return CoalesceWindow
}

// Coalesce reports whether the notice is folded into an unread one.
func (n *Notification) Coalesce() bool { return n.coalesce }

// MergedInto points the notice at the stored row it was folded into, so the
// live push names a notification that exists.
func (n *Notification) MergedInto(id ID) { n.id = id }

// SetDelivery sets the reason and event count read from persistence.
func (n *Notification) SetDelivery(reason string, count int) {
	n.reason, n.count = reason, count
}

// Preferences represents user notification preferences.
type Preferences struct {
	tenantID     shared.ID
	userID       shared.ID
	inAppEnabled bool
	emailDigest  string
	mutedTypes   []string
	minSeverity  string
	updatedAt    time.Time
	autoWatch    bool
	workEmailOff bool
}

// PreferencesParams contains parameters for creating/updating preferences.
type PreferencesParams struct {
	InAppEnabled bool
	EmailDigest  string
	MutedTypes   []string
	MinSeverity  string
	// AutoWatch switches "watch what I take part in" (nil keeps the value).
	AutoWatch *bool
	// WorkEmail switches e-mail about their own work (nil keeps the value).
	WorkEmail *bool
}

// DefaultPreferences returns default preferences.
func DefaultPreferences(tenantID, userID shared.ID) *Preferences {
	return &Preferences{
		tenantID:     tenantID,
		userID:       userID,
		inAppEnabled: true,
		emailDigest:  "none",
		updatedAt:    time.Now(),
		autoWatch:    true,
	}
}

// ReconstitutePref recreates preferences from persistence.
func ReconstitutePref(
	tenantID shared.ID,
	userID shared.ID,
	inAppEnabled bool,
	emailDigest string,
	mutedTypes []string,
	minSeverity string,
	updatedAt time.Time,
) *Preferences {
	return &Preferences{
		tenantID:     tenantID,
		userID:       userID,
		inAppEnabled: inAppEnabled,
		emailDigest:  emailDigest,
		mutedTypes:   mutedTypes,
		minSeverity:  minSeverity,
		updatedAt:    updatedAt,
		autoWatch:    true,
	}
}

// WithAutoWatch sets the "watch what I take part in" switch read from
// persistence; a preferences row that predates it means on.
func (p *Preferences) WithAutoWatch(v bool) *Preferences {
	p.autoWatch = v
	return p
}

// AutoWatch reports whether the person is watched automatically on the items
// they take part in (default on).
func (p *Preferences) AutoWatch() bool { return p.autoWatch }

// WorkEmail reports whether the person wants e-mail about their own work.
func (p *Preferences) WorkEmail() bool { return !p.workEmailOff }

// WithWorkEmail sets the switch read from persistence.
func (p *Preferences) WithWorkEmail(v bool) *Preferences {
	p.workEmailOff = !v
	return p
}

// Getters
func (p *Preferences) TenantID() shared.ID  { return p.tenantID }
func (p *Preferences) UserID() shared.ID    { return p.userID }
func (p *Preferences) InAppEnabled() bool   { return p.inAppEnabled }
func (p *Preferences) EmailDigest() string  { return p.emailDigest }
func (p *Preferences) MutedTypes() []string { return p.mutedTypes }
func (p *Preferences) MinSeverity() string  { return p.minSeverity }
func (p *Preferences) UpdatedAt() time.Time { return p.updatedAt }

// IsTypeMuted checks if a notification type is muted.
func (p *Preferences) IsTypeMuted(notifType string) bool {
	return slices.Contains(p.mutedTypes, notifType)
}

// IsSeverityAllowed checks if a severity meets the minimum threshold.
func (p *Preferences) IsSeverityAllowed(severity string) bool {
	if p.minSeverity == "" {
		return true
	}
	return severityRank(severity) >= severityRank(p.minSeverity)
}

// IsValidSeverity checks if a string is a valid severity value.
func IsValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	}
	return false
}

// IsValidType checks if a string is a valid notification type.
func IsValidType(t string) bool {
	switch t {
	case TypeFindingNew, TypeFindingAssigned, TypeFindingStatusChange,
		TypeFindingComment, TypeFindingMention,
		TypeScanStarted, TypeScanCompleted, TypeScanFailed,
		TypeAssetDiscovered,
		TypeMemberInvited, TypeMemberJoined, TypeRoleChanged,
		TypeCampaignMemberAdded, TypeCampaignMemberRemoved, TypeCampaignMemberRoleChange,
		TypeCampaignStatusChange,
		TypeSLABreach, TypeSystemAlert, TypeSSOChangePending, TypeSSOConnectionChanged,
		TypeMemberLifecycle, TypeCISecurity, TypeSensorSecurity, TypeScopeChange,
		TypeScanWindowOverride, TypeScanApproval, TypeAttackSurfaceDigest, TypeCoverageGap,
		TypeFindingApproval, TypeFindingApprovalDigest, TypeMCPAccessRequest,
		TypeEmergingThreat, TypeEmergingThreatDigest, TypeOwnerConfirmation, TypeRemediationTask, TypeAIAgentWork:
		return true
	}
	return false
}

func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Allows reports whether a notification of this type and severity should
// reach the user in-app: the inbox list, the unread badge and the real-time
// push. It is the single definition of what the stored preferences mean; the
// repository's SQL filter mirrors it and is tested against it.
func (p *Preferences) Allows(notifType, severity string) bool {
	if p == nil {
		return true
	}
	return p.inAppEnabled && !p.IsTypeMuted(notifType) && p.IsSeverityAllowed(severity)
}

// UserChannel is the WebSocket channel that carries one user's in-app
// notifications within one tenant: "user:{tenant_id}:{user_id}". Only a
// connection authenticated as that user in that tenant may subscribe to it.
func UserChannel(tenantID, userID string) string {
	return UserChannelPrefix + tenantID + ":" + userID
}

// UserChannelPrefix is the channel-type prefix of UserChannel.
const UserChannelPrefix = "user:"
