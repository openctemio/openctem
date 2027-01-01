package handler

import (
	"net/http"
	"sort"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RemediationNotConfirmed counts findings left new, by reason.
type RemediationNotConfirmed struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// RemediationConfirmResult is what "confirm them too" did; absent when it was
// not asked for.
type RemediationConfirmResult struct {
	Confirmed    *int                      `json:"confirmed,omitempty"`
	NotConfirmed []RemediationNotConfirmed `json:"not_confirmed,omitempty"`
}

// refuseConfirmNew answers 403 to somebody who asks to confirm without the
// right to, before anything is written or assigned.
func refuseConfirmNew(w http.ResponseWriter, r *http.Request, asked bool) bool {
	if !asked || middleware.HasPermission(r.Context(), permission.FindingsStatus.String()) {
		return false
	}
	apierror.Forbidden("Confirming findings needs findings:status; nothing was changed").
		WithDetails(middleware.PermissionDeniedDetails{MissingPermissions: []string{permission.FindingsStatus.String()}}).
		WriteJSON(w)
	return true
}

// confirmNew runs "confirm them too" after the work was given out. A failure
// here does not undo the assignment: it is logged and nothing is counted.
func (h *RemediationTaskHandler) confirmNew(r *http.Request, tenantID shared.ID, asked bool, out *RemediationConfirmResult, only []shared.ID, taskIDs ...shared.ID) {
	if !asked {
		return
	}
	confirmed := 0
	left := map[string]int{}
	for _, id := range taskIDs {
		res, err := h.service.ConfirmNew(r.Context(), tenantID, id, only, callerID(r))
		if err != nil {
			h.logger.Error("confirm new findings of a task", "task_id", id.String(), "error", err)
			continue
		}
		confirmed += res.Confirmed
		for code, n := range res.NotConfirmed {
			left[code] += n
		}
	}
	out.Confirmed = &confirmed
	for code, n := range left {
		out.NotConfirmed = append(out.NotConfirmed, RemediationNotConfirmed{Code: code, Count: n})
	}
	sort.Slice(out.NotConfirmed, func(i, j int) bool { return out.NotConfirmed[i].Code < out.NotConfirmed[j].Code })
}
