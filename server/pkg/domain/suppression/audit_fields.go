package suppression

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Keys of AuditFields. AuditFieldDescription is the rule's note: free text the
// audit log never copies.
const (
	AuditFieldDescription = "description"
	auditFieldName        = "name"
	auditFieldTier        = "tier"
)

// ExpiredRule is a rule the expiry job ended.
type ExpiredRule struct {
	ID        shared.ID
	TenantID  shared.ID
	Name      string
	ExpiresAt time.Time
}

// AuditFields are the fields a person sets on a rule, as the organization's
// audit log records them when a rule is created or edited. An empty field is
// left out.
func (r *Rule) AuditFields() map[string]any {
	out := map[string]any{}
	for k, v := range map[string]string{
		auditFieldName: r.name, AuditFieldDescription: r.description, "suppression_type": string(r.suppressionType),
		"rule_id": r.ruleID, "tool_name": r.toolName, "path_pattern": r.pathPattern,
		"reason_code": r.reasonCode, auditFieldTier: r.tier,
	} {
		if v != "" {
			out[k] = v
		}
	}
	if r.assetID != nil && !r.assetID.IsZero() {
		out["asset_id"] = r.assetID.String()
	}
	if r.expiresAt != nil {
		out["expires_at"] = r.expiresAt.UTC().Format(time.RFC3339)
	}
	if r.reviewFlaggedAt != nil {
		out["review_flagged_at"] = r.reviewFlaggedAt.UTC().Format(time.RFC3339)
	}
	return out
}
