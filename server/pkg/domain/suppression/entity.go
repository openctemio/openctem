// Package suppression provides domain logic for platform-controlled false positive management.
package suppression

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tool"
)

// SuppressionType represents the type of suppression.
type SuppressionType string

const (
	SuppressionTypeFalsePositive SuppressionType = "false_positive"
	SuppressionTypeAcceptedRisk  SuppressionType = "accepted_risk"
	SuppressionTypeWontFix       SuppressionType = "wont_fix"
)

// Disposition is the finding status a rule of this type gives the findings it
// matches (research 18 F7, owner decision O9): a false-positive rule marks the
// finding false_positive; accepted-risk and won't-fix rules mark it accepted.
func (t SuppressionType) Disposition() string {
	if t == SuppressionTypeFalsePositive {
		return "false_positive"
	}
	return "accepted"
}

// IsValid checks if the suppression type is valid.
func (t SuppressionType) IsValid() bool {
	switch t {
	case SuppressionTypeFalsePositive, SuppressionTypeAcceptedRisk, SuppressionTypeWontFix:
		return true
	default:
		return false
	}
}

// RuleStatus represents the approval status of a suppression rule.
type RuleStatus string

const (
	RuleStatusPending  RuleStatus = "pending"
	RuleStatusApproved RuleStatus = "approved"
	RuleStatusRejected RuleStatus = "rejected"
	RuleStatusExpired  RuleStatus = "expired"
	// RuleStatusDeleted: the rule was removed by a person. It stays readable
	// with every criterion, never matches a finding and cannot change.
	RuleStatusDeleted RuleStatus = "deleted"
)

// IsValid checks if the rule status is valid.
func (s RuleStatus) IsValid() bool {
	switch s {
	case RuleStatusPending, RuleStatusApproved, RuleStatusRejected, RuleStatusExpired, RuleStatusDeleted:
		return true
	default:
		return false
	}
}

// Rule represents a suppression rule for findings.
type Rule struct {
	id       shared.ID
	tenantID shared.ID

	// Matching criteria
	ruleID      string     // Tool rule ID pattern (e.g., "semgrep.sql-injection")
	toolName    string     // Tool name (e.g., "semgrep", "betterleaks")
	pathPattern string     // File path pattern (glob: "tests/**")
	assetID     *shared.ID // Optional: limit to specific asset

	// Details
	name            string
	description     string
	suppressionType SuppressionType

	// Approval workflow
	status           RuleStatus
	requestedBy      shared.ID
	requestedByActor string
	requestedAt      time.Time
	approvedBy       *shared.ID
	approvedAt       *time.Time
	rejectedBy       *shared.ID
	rejectedAt       *time.Time
	rejectionReason  string
	deletedBy        *shared.ID
	deletedAt        *time.Time

	// Expiration
	expiresAt *time.Time

	// Review flag: set when the platform gave the rule an end it did not
	// have (rules made before an end was required); cleared when a person
	// edits the rule.
	reviewFlaggedAt *time.Time
	reviewReason    string

	// newEditor: see NewEditor; raisedFrom: see RaisedFrom (never stored).
	newEditor  shared.ID
	raisedFrom approvalpolicy.Tier

	// Approval policy (RFC-111): the structured reason, the tier and the
	// number of approvers; collected sign-offs (read only).
	reasonCode         string
	tier               string
	requiredApprovals  int
	approvalsCollected int

	// Audit
	createdAt time.Time
	updatedAt time.Time
}

// NewRule creates a new suppression rule.
func NewRule(
	tenantID shared.ID,
	name string,
	suppressionType SuppressionType,
	requestedBy shared.ID,
) (*Rule, error) {
	if tenantID.IsZero() {
		return nil, fmt.Errorf("%w: tenant id is required", shared.ErrValidation)
	}
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", shared.ErrValidation)
	}
	if !suppressionType.IsValid() {
		return nil, fmt.Errorf("%w: invalid suppression type", shared.ErrValidation)
	}
	if requestedBy.IsZero() {
		return nil, fmt.Errorf("%w: requested_by is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	// Every rule ends; callers set the asked end with SetExpiresAt.
	end := now.Add(DefaultRuleDuration)
	return &Rule{
		id:              shared.NewID(),
		expiresAt:       &end,
		tenantID:        tenantID,
		name:            name,
		suppressionType: suppressionType,
		status:          RuleStatusPending,
		requestedBy:     requestedBy,
		requestedAt:     now,
		createdAt:       now,
		updatedAt:       now,
	}, nil
}

// RuleData contains all data needed to reconstitute a Rule from persistence.
type RuleData struct {
	ID              shared.ID
	TenantID        shared.ID
	RuleID          string
	ToolName        string
	PathPattern     string
	AssetID         *shared.ID
	Name            string
	Description     string
	SuppressionType SuppressionType
	Status          RuleStatus
	RequestedBy     shared.ID
	// RequestedByActor names a requester that is not a user (a CI job:
	// "ci:gitlab:alice"); RequestedBy is then zero.
	RequestedByActor string
	RequestedAt      time.Time
	ApprovedBy       *shared.ID
	ApprovedAt       *time.Time
	RejectedBy       *shared.ID
	RejectedAt       *time.Time
	RejectionReason  string
	DeletedBy        *shared.ID
	DeletedAt        *time.Time
	ExpiresAt        *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
	ReviewFlaggedAt  *time.Time
	ReviewReason     string
}

// ReconstituteRule recreates a Rule from persistence.
func ReconstituteRule(data RuleData) *Rule {
	return &Rule{
		id:               data.ID,
		tenantID:         data.TenantID,
		ruleID:           data.RuleID,
		toolName:         data.ToolName,
		pathPattern:      data.PathPattern,
		assetID:          data.AssetID,
		name:             data.Name,
		description:      data.Description,
		suppressionType:  data.SuppressionType,
		status:           data.Status,
		requestedBy:      data.RequestedBy,
		requestedByActor: data.RequestedByActor,
		requestedAt:      data.RequestedAt,
		approvedBy:       data.ApprovedBy,
		approvedAt:       data.ApprovedAt,
		rejectedBy:       data.RejectedBy,
		rejectedAt:       data.RejectedAt,
		rejectionReason:  data.RejectionReason,
		deletedBy:        data.DeletedBy,
		deletedAt:        data.DeletedAt,
		expiresAt:        data.ExpiresAt,
		createdAt:        data.CreatedAt,
		updatedAt:        data.UpdatedAt,
		reviewFlaggedAt:  data.ReviewFlaggedAt,
		reviewReason:     data.ReviewReason,
	}
}

// Getters

func (r *Rule) ID() shared.ID                    { return r.id }
func (r *Rule) TenantID() shared.ID              { return r.tenantID }
func (r *Rule) RuleID() string                   { return r.ruleID }
func (r *Rule) ToolName() string                 { return r.toolName }
func (r *Rule) PathPattern() string              { return r.pathPattern }
func (r *Rule) AssetID() *shared.ID              { return r.assetID }
func (r *Rule) Name() string                     { return r.name }
func (r *Rule) Description() string              { return r.description }
func (r *Rule) SuppressionType() SuppressionType { return r.suppressionType }
func (r *Rule) Status() RuleStatus               { return r.status }
func (r *Rule) RequestedBy() shared.ID           { return r.requestedBy }

// RequestedByActor is the requester when it is not a user ("" otherwise).
func (r *Rule) RequestedByActor() string { return r.requestedByActor }
func (r *Rule) RequestedAt() time.Time   { return r.requestedAt }
func (r *Rule) ApprovedBy() *shared.ID   { return r.approvedBy }
func (r *Rule) ApprovedAt() *time.Time   { return r.approvedAt }
func (r *Rule) RejectedBy() *shared.ID   { return r.rejectedBy }
func (r *Rule) RejectedAt() *time.Time   { return r.rejectedAt }
func (r *Rule) RejectionReason() string  { return r.rejectionReason }
func (r *Rule) ExpiresAt() *time.Time    { return r.expiresAt }
func (r *Rule) CreatedAt() time.Time     { return r.createdAt }
func (r *Rule) UpdatedAt() time.Time     { return r.updatedAt }

// ReviewFlaggedAt is when the rule was flagged for review (nil = not
// flagged); ReviewReason says why (ReviewReasonNoEndDate).
func (r *Rule) ReviewFlaggedAt() *time.Time { return r.reviewFlaggedAt }
func (r *Rule) ReviewReason() string        { return r.reviewReason }

// ClearReview drops the review flag: a person changed the rule.
func (r *Rule) ClearReview() {
	r.reviewFlaggedAt = nil
	r.reviewReason = ""
}

// criteria are the fields that say what the rule matches and that an edit can
// change.
type criteria struct{ ruleID, toolName, pathPattern string }

func (r *Rule) criteria() criteria { return criteria{r.ruleID, r.toolName, r.pathPattern} }

// NewEditor is the person whose change of what the rule matches is not in the
// rule's trail yet (zero: none). The approval policy counts them with the
// editors of the trail.
func (r *Rule) NewEditor() shared.ID { return r.newEditor }

// Setters for criteria

// SetName sets the rule name.
func (r *Rule) SetName(name string) {
	r.name = name
	r.updatedAt = time.Now().UTC()
}

// SetRuleIDPattern sets the rule ID pattern.
func (r *Rule) SetRuleIDPattern(pattern string) {
	r.ruleID = pattern
	r.updatedAt = time.Now().UTC()
}

// SetToolName sets the tool name filter. A retired tool name is stored as
// its replacement ("gitleaks" -> "betterleaks"), the name findings carry.
func (r *Rule) SetToolName(toolName string) {
	r.toolName = tool.CanonicalName(toolName)
	r.updatedAt = time.Now().UTC()
}

// SetPathPattern sets the file path pattern.
func (r *Rule) SetPathPattern(pattern string) {
	r.pathPattern = pattern
	r.updatedAt = time.Now().UTC()
}

// SetAssetID sets the asset ID filter.
func (r *Rule) SetAssetID(assetID *shared.ID) {
	r.assetID = assetID
	r.updatedAt = time.Now().UTC()
}

// SetDescription sets the description.
func (r *Rule) SetDescription(description string) {
	r.description = description
	r.updatedAt = time.Now().UTC()
}

// SetExpiresAt sets the expiration date.
func (r *Rule) SetExpiresAt(expiresAt *time.Time) {
	r.expiresAt = expiresAt
	r.updatedAt = time.Now().UTC()
}

// Workflow methods

// Approve approves the suppression rule.
func (r *Rule) Approve(approvedBy shared.ID) error {
	if r.status != RuleStatusPending {
		return fmt.Errorf("%w: can only approve pending rules", shared.ErrConflict)
	}
	if approvedBy.IsZero() {
		return fmt.Errorf("%w: approved_by is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	r.status = RuleStatusApproved
	r.approvedBy = &approvedBy
	r.approvedAt = &now
	r.updatedAt = now
	return nil
}

// ApprovedTier is how many people stand behind the rule's approval: the tier
// it was approved under. A rule from before tiers were stored was approved by
// one other person, or by its requester alone.
func (r *Rule) ApprovedTier() approvalpolicy.Tier {
	switch t := approvalpolicy.Tier(r.tier); {
	case t.IsValid():
		return t
	case r.approvedBy != nil && *r.approvedBy != r.requestedBy:
		return approvalpolicy.TierPeer
	}
	return approvalpolicy.TierSingle
}

// EnoughFor reports whether the rule was approved by as many people as a
// finding with facts f needs.
func (r *Rule) EnoughFor(needs approvalpolicy.RuleNeeds, f approvalpolicy.Facts) bool {
	return r.ApprovedTier().Rank() >= needs.Tier(KindOf(r.suppressionType), f).Rank()
}

// RaisedFrom is the tier of a rule in force that more people are approving
// now ("" while a rule is approved for the first time).
func (r *Rule) RaisedFrom() approvalpolicy.Tier { return r.raisedFrom }

// complete records the last approval the rule needed, with the tier judged at
// that moment. A rule in force keeps who approved it first and when; its trail
// and the sign-offs name the others.
func (r *Rule) complete(by shared.ID, tier approvalpolicy.Tier, required int) error {
	if r.raisedFrom == "" {
		if err := r.Approve(by); err != nil {
			return err
		}
	} else {
		r.updatedAt = time.Now().UTC()
	}
	r.SetPolicy(string(tier), required)
	return nil
}

// Reject rejects the suppression rule.
func (r *Rule) Reject(rejectedBy shared.ID, reason string) error {
	if r.status != RuleStatusPending {
		return fmt.Errorf("%w: can only reject pending rules", shared.ErrConflict)
	}
	if rejectedBy.IsZero() {
		return fmt.Errorf("%w: rejected_by is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	r.status = RuleStatusRejected
	r.rejectedBy = &rejectedBy
	r.rejectedAt = &now
	r.rejectionReason = reason
	r.updatedAt = now
	return nil
}

// SetDeleted restores the stored delete record (repositories only).
func (r *Rule) SetDeleted(at time.Time, by *shared.ID) {
	r.deletedAt, r.deletedBy = &at, by
}

// DeletedBy is who removed the rule (nil: nobody, or the account is erased).
func (r *Rule) DeletedBy() *shared.ID { return r.deletedBy }

// DeletedAt is when the rule was removed (nil: not removed).
func (r *Rule) DeletedAt() *time.Time { return r.deletedAt }

// IsDeleted reports whether the rule was removed.
func (r *Rule) IsDeleted() bool { return r.status == RuleStatusDeleted }

// Expire marks the rule as expired.
func (r *Rule) Expire() {
	r.status = RuleStatusExpired
	r.updatedAt = time.Now().UTC()
}

// IsActive checks if the rule is currently active.
func (r *Rule) IsActive() bool {
	if r.status != RuleStatusApproved {
		return false
	}
	if r.expiresAt != nil && r.expiresAt.Before(time.Now().UTC()) {
		return false
	}
	return true
}

// IsExpired checks if the rule has expired.
func (r *Rule) IsExpired() bool {
	return r.expiresAt != nil && r.expiresAt.Before(time.Now().UTC())
}

// HasCriteria checks if the rule has at least one matching criterion.
func (r *Rule) HasCriteria() bool {
	return r.ruleID != "" || r.pathPattern != "" || r.assetID != nil
}

// Validate validates the rule has proper criteria.
func (r *Rule) Validate() error {
	if !r.HasCriteria() {
		return fmt.Errorf("%w: at least one matching criterion is required (rule_id, path_pattern, or asset_id)", shared.ErrValidation)
	}
	if r.CoversEverything() {
		return ErrRuleCoversEverything
	}
	return nil
}

// Values with nothing in common: a pattern that fits all of them fits every
// value. An empty rule ID is not among them: "*" names no rule, whether or not
// it fits a finding without one. Asking the matcher keeps the answer right for
// every way to write such a pattern ("**", "**/*", "/**").
var (
	unlikeRuleIDs = []string{"a", "Z.9", "-x/y", "_"}                                    //nolint:gochecknoglobals // fixed list
	unlikePaths   = []string{"a", "b.c", "dir/x", "/abs/y.z", "d/e/f/Q", ".hidden", "-"} //nolint:gochecknoglobals // fixed list
)

// CoversEverything reports whether no criterion narrows the rule: it names no
// asset, and its rule id and its path are empty or fit every value. The tool
// does not count, as for HasCriteria. Such a rule is refused; one stored
// earlier keeps working and is marked.
func (r *Rule) CoversEverything() bool {
	return r.coversEverything((*Rule).MatchesCriteria)
}

func (r *Rule) coversEverything(matches func(*Rule, FindingMatch) bool) bool {
	if r.assetID != nil {
		return false
	}
	fitsAll := func(probe Rule, values []string, finding func(string) FindingMatch) bool {
		for _, v := range values {
			if !matches(&probe, finding(v)) {
				return false
			}
		}
		return true
	}
	return fitsAll(Rule{ruleID: r.ruleID}, unlikeRuleIDs, func(v string) FindingMatch { return FindingMatch{RuleID: v} }) &&
		fitsAll(Rule{pathPattern: r.pathPattern}, unlikePaths, func(v string) FindingMatch { return FindingMatch{FilePath: v} })
}

// MatchesFinding checks if the rule matches a finding.
type FindingMatch struct {
	ToolName string
	RuleID   string
	FilePath string
	AssetID  shared.ID
}

// Matches checks if this suppression rule is active and matches the given
// finding.
func (r *Rule) Matches(f FindingMatch) bool {
	return r.IsActive() && r.MatchesCriteria(f)
}

// MatchesCriteria checks the rule's criteria (tool, rule id, asset, path)
// against the finding, whatever the rule's status. Matches adds the active
// check; the approval preview uses this on a rule that is still pending.
func (r *Rule) MatchesCriteria(f FindingMatch) bool {
	// Check tool name
	if r.toolName != "" && !strings.EqualFold(r.toolName, f.ToolName) {
		return false
	}

	// Check rule ID (supports wildcard suffix)
	if r.ruleID != "" {
		if strings.HasSuffix(r.ruleID, "*") {
			prefix := strings.TrimSuffix(r.ruleID, "*")
			if !strings.HasPrefix(f.RuleID, prefix) {
				return false
			}
		} else if r.ruleID != f.RuleID {
			return false
		}
	}

	// Check asset ID
	if r.assetID != nil && *r.assetID != f.AssetID {
		return false
	}

	// Check path pattern (glob matching). A finding with no file path (DAST,
	// network, infrastructure) never matches a path condition: skipping the
	// condition made a path-only rule such as "test/**" suppress every
	// path-less finding in the tenant.
	if r.pathPattern != "" {
		if f.FilePath == "" {
			return false
		}
		matched, err := filepath.Match(r.pathPattern, f.FilePath)
		if err != nil || !matched {
			// Try with ** pattern support
			if !matchGlob(r.pathPattern, f.FilePath) {
				return false
			}
		}
	}

	return true
}

// matchGlob provides extended glob matching with ** support.
func matchGlob(pattern, path string) bool {
	// Handle ** patterns
	if strings.Contains(pattern, "**") {
		parts := strings.Split(pattern, "**")
		if len(parts) == 2 {
			prefix := parts[0]
			suffix := parts[1]

			// Check prefix
			if prefix != "" && !strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")) {
				return false
			}

			// Check suffix
			if suffix != "" {
				suffix = strings.TrimPrefix(suffix, "/")
				matched, _ := filepath.Match(suffix, filepath.Base(path))
				if !matched && !strings.HasSuffix(path, suffix) {
					return false
				}
			}

			return true
		}
	}

	// Fallback to standard glob
	matched, _ := filepath.Match(pattern, path)
	return matched
}

// ReasonCode is the structured reason of the rule (a false-positive
// justification or an accepted-risk reason, the finding closure reason
// catalog); empty on a rule made before codes were required.
func (r *Rule) ReasonCode() string { return r.reasonCode }

// Tier and RequiredApprovals are what the approval policy gave the rule
// (server/docs/rfcs/RFC-111-approval-policy.md); empty / 0 on a rule made
// before the policy. ApprovalsCollected is how many people signed off.
func (r *Rule) Tier() string              { return r.tier }
func (r *Rule) RequiredApprovals() int    { return r.requiredApprovals }
func (r *Rule) ApprovalsCollected() int   { return r.approvalsCollected }
func (r *Rule) SetReasonCode(code string) { r.reasonCode = code }

// SetPolicy records the approval policy's evaluation of the rule.
func (r *Rule) SetPolicy(tier string, required int) {
	r.tier, r.requiredApprovals = tier, required
}

// SetPolicyInfo restores the stored policy fields (repositories only).
func (r *Rule) SetPolicyInfo(reasonCode, tier string, required, collected int) {
	r.reasonCode, r.tier, r.requiredApprovals, r.approvalsCollected = reasonCode, tier, required, collected
}
