package handler

import (
	"context"
	"net/http"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func complianceAuditContext(r *http.Request) auditapp.AuditContext {
	ctx := r.Context()
	return auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(ctx),
		ActorID:    middleware.GetUserID(ctx),
		ActorEmail: auditActorEmail(ctx),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(ctx),
	}
}

// findingCounts returns the open mapped findings per control for a caller who
// may read findings and their mappings, and nil for anyone else: their answer
// carries no count, not a zero.
func (h *ComplianceHandler) findingCounts(ctx context.Context, tenantID string, controlIDs []string) (map[string]*int, error) {
	if !middleware.HasPermission(ctx, permission.FindingsRead.String()) ||
		!middleware.HasPermission(ctx, permission.ComplianceMappingsRead.String()) {
		return nil, nil
	}
	ids := make([]shared.ID, 0, len(controlIDs))
	for _, s := range controlIDs {
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	counts, err := h.service.OpenFindingCounts(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*int, len(ids))
	for _, id := range ids {
		n := counts[id]
		out[id.String()] = &n
	}
	return out, nil
}

func (h *ComplianceHandler) fillControlCounts(ctx context.Context, tenantID string, items []ComplianceControlResponse) error {
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].ID
	}
	counts, err := h.findingCounts(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].FindingCount = counts[items[i].ID]
	}
	return nil
}

func (h *ComplianceHandler) fillAssessmentCounts(ctx context.Context, tenantID string, items []ComplianceAssessmentResponse) error {
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].ControlID
	}
	counts, err := h.findingCounts(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].FindingCount = counts[items[i].ControlID]
	}
	return nil
}
