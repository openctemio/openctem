package handler

import (
	"net/http"
	"strings"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Business units and services set the effective criticality of their assets,
// and so the priority of the assets' findings. Changing a criticality, a
// unit's place in the hierarchy or the assets linked needs the permission
// that changes other priority inputs (ctem:priority_rules:write: owners,
// administrators and the program lead role); names, descriptions and owners
// stay editable with the area's write permission. Every change is audited
// with the values before and after; a lowered criticality is recorded at
// High severity with its reason.

// canChangeBusinessContext reports whether the caller may change what a
// business unit or service contributes to finding priority.
func canChangeBusinessContext(r *http.Request) bool {
	return middleware.HasPermission(r.Context(), permission.PriorityRulesWrite.String())
}

// recordContextChange records an edit of a business unit or service with
// the values before and after. A lowered criticality raises the severity to
// High and carries the reason.
func (c *configAuditor) recordContextChange(r *http.Request, action auditdom.Action, rtype auditdom.ResourceType,
	id, name string, before, after any, fromCrit, toCrit, reason, message string) {
	if c.audit == nil {
		return
	}
	sev := auditdom.SeverityForAction(action)
	event := auditapp.NewChangeEvent(action, rtype, id, before, after).WithResourceName(name)
	if businessunit.CriticalityLowered(fromCrit, toCrit) {
		sev = auditdom.SeverityHigh
		event = event.WithMetadata("criticality_lowered", true).
			WithMetadata("reason", strings.TrimSpace(reason))
	}
	recordConfigAudit(r.Context(), c.audit, nil, configAuditContext(r),
		event.WithSeverity(sev).WithMessage(message))
}

// recordAssetLink records an asset linked to or unlinked from a business
// unit or service. The ids were validated in the caller's tenant before the
// change succeeded.
func (c *configAuditor) recordAssetLink(r *http.Request, action auditdom.Action, rtype auditdom.ResourceType,
	id, assetID, message string) {
	if c.audit == nil {
		return
	}
	recordConfigAudit(r.Context(), c.audit, nil, configAuditContext(r),
		auditapp.NewSuccessEvent(action, rtype, id).
			WithMetadata("asset_id", assetID).
			WithSeverity(auditdom.SeverityForAction(action)).
			WithMessage(message))
}
