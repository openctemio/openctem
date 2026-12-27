package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A person confirms what the page showed. If that is no longer true, neither
// the press nor the call that follows it does anything
// (docs/specs/ai-acts.md, R8b).

const (
	codeConfirmationChanged apierror.Code = "CONFIRMATION_CHANGED"
	// codeConfirmationRestricted: since the page opened, the campaign of one
	// of the findings was closed to AI applications.
	codeConfirmationRestricted apierror.Code = "CONFIRMATION_RESTRICTED"
)

// ConfirmationCheck compares what a confirmation showed with what is true
// now; nil: nothing changed, or the tool has nothing to compare.
type ConfirmationCheck func(ctx context.Context, tenantID, tool string, shown map[string]any) (*ConfirmationChange, error)

// ConfirmationChanged is the ConfirmationCheck of the tools of this handler.
func (h *MCPHandler) ConfirmationChanged(ctx context.Context, tenantID, tool string, shown map[string]any) (*ConfirmationChange, error) {
	for i := range h.tools {
		if t := &h.tools[i]; t.Name == tool {
			if t.changed == nil {
				return nil, nil //nolint:nilnil // nothing to compare
			}
			return t.changed(ctx, tenantID, shown)
		}
	}
	return nil, fmt.Errorf("%w: no such tool", shared.ErrNotFound)
}

// SetConfirmationCheck makes confirming depend on the check.
func (h *MCPConnectionsHandler) SetConfirmationCheck(c ConfirmationCheck) { h.changed = c }

func (h *MCPConnectionsHandler) stillAsShown(ctx context.Context, tenantID, userID, id shared.ID) (*ConfirmationChange, error) {
	v, err := h.svc.GetConfirmation(ctx, tenantID, userID, id)
	if err != nil {
		return nil, err
	}
	// One that is answered or over is that, whatever became of the findings.
	if v.Status != mcpoauth.ConfirmationPending || v.Expired {
		return nil, mcpoauth.ErrNotFound
	}
	return h.changed(ctx, tenantID.String(), v.Tool, v.SummaryParams)
}

// errNoLongerAsShown is the answer to an application whose confirmed action
// was stopped.
var errNoLongerAsShown = fmt.Errorf("%w: what the user confirmed is no longer true, so nothing was done; read the findings again, and ask again if it still holds", shared.ErrConflict)

// stoppedReason is why the check stopped an action; empty when it could not
// be made.
func stoppedReason(err error) string {
	switch {
	case errors.As(err, new(mcpRestrictedError)):
		return mcpoauthapp.StoppedRestricted
	case errors.Is(err, errNoLongerAsShown):
		return mcpoauthapp.StoppedChanged
	}
	return ""
}

// actStopped records why a confirmed action of p was not done.
func (h *MCPHandler) actStopped(r *http.Request, p *mcpoauthapp.Principal, id string, err error) {
	reason := stoppedReason(err)
	tid, err1 := shared.IDFromString(p.TenantID)
	uid, err2 := shared.IDFromString(p.UserID)
	cid, err3 := shared.IDFromString(id)
	if reason == "" || err1 != nil || err2 != nil || err3 != nil {
		return
	}
	h.confirmer.ConfirmationStopped(r.Context(), tid, uid, cid, reason, mcpoauthapp.Actor{
		IP: auditClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	})
}

// stillAsShown is the same check when the application comes back with a
// confirmation, which is used up by then.
func (h *MCPHandler) stillAsShown(ctx context.Context, p *mcpoauthapp.Principal, tool *mcpTool, id string) error {
	if tool.changed == nil {
		return nil
	}
	tid, err1 := shared.IDFromString(p.TenantID)
	uid, err2 := shared.IDFromString(p.UserID)
	cid, err3 := shared.IDFromString(id)
	if err1 != nil || err2 != nil || err3 != nil {
		return shared.ErrNotFound
	}
	v, err := h.confirmer.GetConfirmation(ctx, tid, uid, cid)
	if err != nil {
		return err
	}
	c, err := tool.changed(ctx, p.TenantID, v.SummaryParams)
	if err != nil || c == nil {
		return err
	}
	return errNoLongerAsShown
}
