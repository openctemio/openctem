package handler

import (
	"context"
	"net/http"
	"reflect"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ctemcycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Keys of a cycle's before and after values in the audit log.
const (
	auditCycleStatus     = "status"
	auditCycleProfileIDs = "profile_ids"
	auditCycleScopeNotes = "scope_refinement_notes"
)

// cycleAuditContext is who made the request.
func cycleAuditContext(r *http.Request) auditapp.AuditContext {
	return auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
}

// auditCycle records a write that has happened. A record that fails is
// logged and does not undo the write.
func (h *CTEMCycleHandler) auditCycle(r *http.Request, action auditdom.Action, cycleID, name string, changes *auditdom.Changes) {
	if h.audit == nil {
		return
	}
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeCTEMCycle, cycleID).
		WithResourceName(name).
		WithChanges(changes).
		WithSeverity(auditdom.SeverityForAction(action))
	if err := h.audit.LogEvent(r.Context(), cycleAuditContext(r), event); err != nil {
		h.logger.Error("ctem cycle: audit", "cycle_id", sanitizeLogField(cycleID),
			"action", string(action), "error", logger.SanitizeError(err))
	}
}

// cycleValues is what a create or an edit can set.
func cycleValues(c ctemcycle.Record) map[string]any {
	return map[string]any{
		fieldName: c.Name, fieldDescription: c.Description,
		"start_date": c.StartDate, "end_date": c.EndDate, "charter": c.Charter,
	}
}

// cycleEdit is the values an edit changed.
func cycleEdit(before, after ctemcycle.Record) *auditdom.Changes {
	changes := auditdom.NewChanges()
	was := cycleValues(before)
	for k, v := range cycleValues(after) {
		if !reflect.DeepEqual(was[k], v) {
			changes.Set(k, was[k], v)
		}
	}
	return changes
}

// cycleCreation is a new cycle's values.
func cycleCreation(c ctemcycle.Record) *auditdom.Changes {
	changes := auditdom.NewChanges()
	for k, v := range cycleValues(c) {
		changes.SetAfter(k, v)
	}
	return changes.SetAfter(auditCycleStatus, c.Status)
}

// cycleStatusChange is a move from one status to another.
func cycleStatusChange(from, to string) *auditdom.Changes {
	return auditdom.NewChanges().Set(auditCycleStatus, from, to)
}

func cycleNotes(c ctemcycle.Record) string {
	notes, _ := c.Charter[auditCycleScopeNotes].(string)
	return notes
}

// linkedProfileIDs lists the attacker profiles linked to a cycle.
func (h *CTEMCycleHandler) linkedProfileIDs(ctx context.Context, tid, id shared.ID) ([]string, error) {
	records, err := h.repo.ListProfiles(ctx, tid, id)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(records))
	for _, rec := range records {
		ids = append(ids, rec.ID)
	}
	return ids, nil
}

// auditProfiles records a change of a cycle's linked profiles.
func (h *CTEMCycleHandler) auditProfiles(r *http.Request, action auditdom.Action, tid, id shared.ID, before []string) {
	after, err := h.linkedProfileIDs(r.Context(), tid, id)
	if err != nil {
		h.logger.Error("ctem cycle: read profiles for the audit", "cycle_id", id.String(), "error", logger.SanitizeError(err))
	}
	h.auditCycle(r, action, id.String(), "", auditdom.NewChanges().Set(auditCycleProfileIDs, before, after))
}

// cycleDates writes the 400 and reports false when a cycle would end before
// it starts.
func cycleDates(w http.ResponseWriter, start, end string) bool {
	day := func(v string) (time.Time, bool) {
		if len(v) > len(time.DateOnly) {
			v = v[:len(time.DateOnly)]
		}
		t, err := time.Parse(time.DateOnly, v)
		return t, err == nil
	}
	s, okStart := day(start)
	e, okEnd := day(end)
	if okStart && okEnd && e.Before(s) {
		apierror.BadRequest("the end date is before the start date").WriteJSON(w)
		return false
	}
	return true
}
