package handler

import (
	"context"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingApprovalShort says why an exception that matches a finding does not
// close it. Exceptions are named only for a reader who may read them.
type FindingApprovalShort struct {
	RuleID   string `json:"rule_id,omitempty"`
	RuleName string `json:"rule_name,omitempty"`
	// Has is the tier the exception was approved under, Needs the one this
	// finding asks for.
	Has   string `json:"has" enums:"single,peer,security,dual"`
	Needs string `json:"needs" enums:"peer,security,dual"`
}

// FindingExceptionReader finds the exception that matches an open finding and
// is short of approval (*suppression.Service).
type FindingExceptionReader interface {
	ShortOn(ctx context.Context, tenantID, findingID shared.ID, match suppression.FindingMatch) (*suppression.FindingShortfall, error)
}

// SetExceptionReader wires the exceptions of the single-finding answer.
func (h *VulnerabilityHandler) SetExceptionReader(r FindingExceptionReader) { h.exceptions = r }

// enrichFindingWithException adds approval_short to an open finding. Best
// effort: without it the finding is still answered.
func (h *VulnerabilityHandler) enrichFindingWithException(ctx context.Context, f *vulnerability.Finding, resp *FindingResponse) {
	if h.exceptions == nil || !vulnerability.IsOpenStatus(f.Status()) {
		return
	}
	short, err := h.exceptions.ShortOn(ctx, f.TenantID(), f.ID(), suppression.FindingMatch{
		ToolName: f.ToolName(), RuleID: f.RuleID(), FilePath: f.FilePath(), AssetID: f.AssetID()})
	if err != nil {
		h.logger.Warn("exceptions of the finding not read", "finding_id", f.ID().String(), "error", err)
		return
	}
	if short == nil {
		return
	}
	resp.ApprovalShort = &FindingApprovalShort{Has: string(short.Has), Needs: string(short.Needs)}
	if middleware.HasPermission(ctx, permission.SuppressionsRead.String()) {
		resp.ApprovalShort.RuleID, resp.ApprovalShort.RuleName = short.Rule.ID().String(), short.Rule.Name()
	}
}
