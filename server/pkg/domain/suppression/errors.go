package suppression

import (
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Domain errors for suppression rules.
var (
	ErrRuleNotFound      = errors.New("suppression rule not found")
	ErrRuleAlreadyExists = errors.New("suppression rule already exists")
	ErrRuleNotPending    = errors.New("suppression rule is not pending")
	// ErrRuleDeleted: the rule was removed and can no longer change.
	ErrRuleDeleted       = fmt.Errorf("%w: the suppression rule was deleted", shared.ErrConflict)
	ErrRuleExpired       = errors.New("suppression rule has expired")
	ErrInvalidCriteria   = errors.New("invalid suppression criteria")
	ErrSuppressionExists = errors.New("finding already suppressed by this rule")

	// ErrRuleCoversEverything: no criterion narrows the rule
	// (docs/specs/suppression-rule-criteria.md).
	ErrRuleCoversEverything = fmt.Errorf("%w: the rule would cover every finding: name a rule ID, a path or an asset", shared.ErrValidation)

	// ErrSelfApproval: the requester tried to approve their own rule while
	// another person could approve it (owner decision B16).
	ErrSelfApproval = fmt.Errorf("%w: a suppression rule must be approved by someone other than its requester", shared.ErrForbidden)
	// ErrRuleNotFlagged: the rule has no review flag to clear.
	ErrRuleNotFlagged = fmt.Errorf("%w: the rule is not flagged for review", shared.ErrConflict)
	// ErrSelfApprovalAfterRemoval: a member was suspended or removed in the
	// last 7 days, so an owner may not approve their own rule yet.
	ErrSelfApprovalAfterRemoval = fmt.Errorf("%w: a member of the organization was suspended or removed in the last 7 days", shared.ErrForbidden)
	// ErrSelfApprovalNeedsReason: an owner approving their own rule states why.
	ErrSelfApprovalNeedsReason = fmt.Errorf("%w: approving your own rule needs a reason", shared.ErrValidation)
	// ErrSelfApprovalNeedsTOTP: the owner has no authenticator app, so their
	// own approval cannot be proven fresh.
	ErrSelfApprovalNeedsTOTP = fmt.Errorf("%w: approving your own rule needs an authenticator app; set one up first", shared.ErrForbidden)
	// ErrSelfApprovalBadCode: the authenticator code is missing, wrong or
	// already used.
	ErrSelfApprovalBadCode = fmt.Errorf("%w: the authenticator code is missing, wrong or already used", shared.ErrForbidden)
	// ErrRuleChangedSinceReview: the rule was edited after the approver
	// loaded it; the approver must review the current version.
	ErrRuleChangedSinceReview = fmt.Errorf("%w: the rule changed since you reviewed it; review it again", shared.ErrConflict)
	// ErrReviewedVersionRequired: an approval must name the version reviewed.
	ErrReviewedVersionRequired = fmt.Errorf("%w: reviewed_updated_at is required to approve a rule", shared.ErrValidation)
)
