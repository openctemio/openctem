package handler

// The switches of a ticketing connection
// (docs/specs/jira-changes-without-webhook.md, docs/specs/ticket-sync-switches.md).

import (
	"context"
	"maps"
	"net/http"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
)

// auditFindingFollowsTicket names the switch in the audit log.
const auditFindingFollowsTicket = "finding_follows_ticket"

// jiraReadStates reads how changes of a connection arrive; another
// organization's connection is shared.ErrNotFound.
type jiraReadStates interface {
	State(ctx context.Context, tenantID, integrationID shared.ID) (*jira.ReadState, error)
}

// SetTicketSync wires the switches and the reading state (nil: the routes
// are not served).
func (h *TicketMappingHandler) SetTicketSync(repo ticketsync.Repository, states jiraReadStates) {
	h.sync, h.readStates = repo, states
}

// HasTicketSync reports whether the ticket sync routes are served.
func (h *TicketMappingHandler) HasTicketSync() bool {
	return h != nil && h.sync != nil && h.readStates != nil
}

// TicketSyncRequest changes the switches; a missing one stays as it is.
type TicketSyncRequest struct {
	// FindingFollowsTicket: a move of a linked ticket reaches its findings.
	FindingFollowsTicket *bool `json:"finding_follows_ticket,omitempty"`
	// TicketFollowsFinding: a move of a finding moves its ticket.
	TicketFollowsFinding *bool `json:"ticket_follows_finding,omitempty"`
	// TicketFollowsUnmapped: also in projects without a published field
	// mapping. Left out, it goes on or off with ticket_follows_finding.
	TicketFollowsUnmapped *bool `json:"ticket_follows_unmapped,omitempty"`
	// CheckResultComments: retest and scan results are posted on the ticket.
	CheckResultComments *bool `json:"check_result_comments,omitempty"`
}

// TicketSyncResponse is a connection's switches and how changes arrive.
type TicketSyncResponse struct {
	FindingFollowsTicket  bool                 `json:"finding_follows_ticket"`
	TicketFollowsFinding  bool                 `json:"ticket_follows_finding"`
	TicketFollowsUnmapped bool                 `json:"ticket_follows_unmapped"`
	CheckResultComments   bool                 `json:"check_result_comments"`
	ChangesFromJira       jira.ChangesFromJira `json:"changes_from_jira"`
}

func (h *TicketMappingHandler) ticketSyncState(w http.ResponseWriter, r *http.Request, tid, iid shared.ID) (*jira.ReadState, bool) {
	st, err := h.readStates.State(r.Context(), tid, iid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "integration")
		return nil, false
	}
	return st, true
}

// answerTicketSync writes the connection's switches; the caller has checked
// that the connection is the organization's.
func (h *TicketMappingHandler) answerTicketSync(w http.ResponseWriter, r *http.Request, tid, iid shared.ID, st *jira.ReadState) {
	sw, err := h.sync.Get(r.Context(), tid, iid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "integration")
		return
	}
	writeJSON(w, http.StatusOK, TicketSyncResponse{FindingFollowsTicket: st.FollowsTicket,
		TicketFollowsFinding: sw.TicketFollowsFinding, TicketFollowsUnmapped: sw.TicketFollowsUnmapped,
		CheckResultComments: sw.CheckResultComments, ChangesFromJira: jira.DescribeChanges(*st, time.Now())})
}

// outboundSwitches is what the audit log records of a change.
func outboundSwitches(sw ticketsync.Settings) map[string]any {
	return map[string]any{"ticket_follows_finding": sw.TicketFollowsFinding,
		"ticket_follows_unmapped": sw.TicketFollowsUnmapped, "check_result_comments": sw.CheckResultComments}
}

// GetTicketSync handles GET /api/v1/integrations/{id}/ticket-sync.
//
//	@Summary		How a Jira connection keeps tickets and findings together
//	@Description	Whether findings follow their tickets, and how changes arrive from Jira now: state is off, paused, waiting (no linked ticket yet), starting, on or problem; via is reading or webhook.
//	@Tags			Integrations
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id	path		string	true	"Integration ID"
//	@Success		200	{object}	TicketSyncResponse
//	@Failure		404	{object}	apierror.Error
//	@Router			/integrations/{id}/ticket-sync [get]
func (h *TicketMappingHandler) GetTicketSync(w http.ResponseWriter, r *http.Request) {
	tid, iid, ok := h.policyTarget(w, r)
	if !ok {
		return
	}
	if st, ok := h.ticketSyncState(w, r, tid, iid); ok {
		h.answerTicketSync(w, r, tid, iid, st)
	}
}

// PutTicketSync handles PUT /api/v1/integrations/{id}/ticket-sync.
//
//	@Summary		Change how a Jira connection keeps tickets and findings together
//	@Description	A missing field stays as it is. With finding_follows_ticket on, OpenCTEM asks Jira for changes, also without a webhook. Changes made in Jira before are not taken over. ticket_follows_finding moves tickets with their findings; ticket_follows_unmapped does so in projects without a published field mapping, and left out it goes on or off with ticket_follows_finding; check_result_comments posts retest and scan results. Requires a recent sign-in. Audited.
//	@Tags			Integrations
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id		path		string				true	"Integration ID"
//	@Param			body	body		TicketSyncRequest	true	"Switches to change"
//	@Success		200	{object}	TicketSyncResponse
//	@Failure		400	{object}	apierror.Error
//	@Failure		404	{object}	apierror.Error
//	@Router			/integrations/{id}/ticket-sync [put]
func (h *TicketMappingHandler) PutTicketSync(w http.ResponseWriter, r *http.Request) {
	tid, iid, ok := h.policyTarget(w, r)
	if !ok {
		return
	}
	var req TicketSyncRequest
	if !h.decode(w, r, &req) {
		return
	}
	before, ok := h.ticketSyncState(w, r, tid, iid)
	if !ok {
		return
	}
	if want := req.FindingFollowsTicket; want != nil && *want != before.FollowsTicket {
		if err := h.sync.SetFindingFollowsTicket(r.Context(), tid, iid, *want, mappingActor(r)); err != nil {
			apierror.WriteServiceError(w, h.logger, err, "integration")
			return
		}
		ev := auditapp.NewChangeEvent(auditdom.ActionIntegrationUpdated, auditdom.ResourceTypeIntegration, iid.String(),
			map[string]any{auditFindingFollowsTicket: before.FollowsTicket}, map[string]any{auditFindingFollowsTicket: *want}).
			WithSeverity(auditdom.SeverityMedium).
			WithMessage("Changes from Jira tickets to findings switched").
			WithMetadata("integration_id", iid.String())
		recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), ev)
	}
	change := ticketsync.OutboundChange{TicketFollowsFinding: req.TicketFollowsFinding,
		TicketFollowsUnmapped: req.TicketFollowsUnmapped, CheckResultComments: req.CheckResultComments}
	if !change.Empty() && !h.saveOutbound(w, r, tid, iid, change) {
		return
	}
	if st, ok := h.ticketSyncState(w, r, tid, iid); ok {
		h.answerTicketSync(w, r, tid, iid, st)
	}
}

// saveOutbound stores and audits what a connection writes to its tickets;
// false when it has answered with an error.
func (h *TicketMappingHandler) saveOutbound(w http.ResponseWriter, r *http.Request, tid, iid shared.ID, change ticketsync.OutboundChange) bool {
	before, err := h.sync.Get(r.Context(), tid, iid)
	if err == nil {
		err = h.sync.SetOutbound(r.Context(), tid, iid, change, mappingActor(r))
	}
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "integration")
		return false
	}
	after, err := h.sync.Get(r.Context(), tid, iid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "integration")
		return false
	}
	was, is := outboundSwitches(before), outboundSwitches(after)
	if !maps.Equal(was, is) {
		recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r),
			auditapp.NewChangeEvent(auditdom.ActionIntegrationUpdated, auditdom.ResourceTypeIntegration, iid.String(), was, is).
				WithSeverity(auditdom.SeverityMedium).
				WithMessage("What the connection writes to its tickets changed").
				WithMetadata("integration_id", iid.String()))
	}
	return true
}
