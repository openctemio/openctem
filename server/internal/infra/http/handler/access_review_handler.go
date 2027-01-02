package handler

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	reviewapp "github.com/openctemio/openctem/server/internal/app/accessreview"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	dom "github.com/openctemio/openctem/server/pkg/domain/accessreview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The two groups of an open review's rows.
const (
	groupToCheck   = "to_check"
	groupUnchanged = "unchanged"
)

// AccessReviewHandler serves the review of who has access to the
// organization. The organization is always the session's.
type AccessReviewHandler struct {
	svc    *reviewapp.Service
	logger *logger.Logger
}

// NewAccessReviewHandler creates the handler.
func NewAccessReviewHandler(svc *reviewapp.Service, log *logger.Logger) *AccessReviewHandler {
	return &AccessReviewHandler{svc: svc, logger: log}
}

// AccessReviewInfo describes one review.
type AccessReviewInfo struct {
	ID         string     `json:"id"`
	Status     string     `json:"status" enums:"open,finished"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// AccessReviewRow is one person, machine account or key, with the access it
// has now.
type AccessReviewRow struct {
	MemberID      string     `json:"member_id"`
	Kind          string     `json:"kind" enums:"person,machine,key"`
	Name          string     `json:"name"`
	Email         string     `json:"email,omitempty"`
	Can           []string   `json:"can"`
	Sees          dom.Sees   `json:"sees"`
	AI            string     `json:"ai" enums:"none,use,work"`
	Apps          int        `json:"apps"`
	Keys          int        `json:"keys"`
	LastSeen      *time.Time `json:"last_seen,omitempty"`
	Flags         []string   `json:"flags"`
	AccessVersion string     `json:"access_version"`
	Decision      string     `json:"decision" enums:"pending,keep"`
	IsSelf        bool       `json:"is_self,omitempty"`
	Removed       bool       `json:"removed,omitempty"`
}

// AccessReviewCounts counts the rows of the open review.
type AccessReviewCounts struct {
	ToCheck          int `json:"to_check"`
	Unchanged        int `json:"unchanged"`
	ToCheckPending   int `json:"to_check_pending"`
	UnchangedPending int `json:"unchanged_pending"`
}

// AccessReviewPage is a page of the open review. review is null when none is
// open.
type AccessReviewPage struct {
	Review     *AccessReviewInfo  `json:"review"`
	LastReview *AccessReviewInfo  `json:"last_review"`
	Data       []AccessReviewRow  `json:"data"`
	Counts     AccessReviewCounts `json:"counts"`
	NextCursor string             `json:"next_cursor"`
}

// AccessReviewDecision keeps one row as it was read.
type AccessReviewDecision struct {
	MemberID      string `json:"member_id"`
	Decision      string `json:"decision" enums:"keep"`
	AccessVersion string `json:"access_version"`
}

// AccessReviewDecisionsRequest decides rows of the open review.
type AccessReviewDecisionsRequest struct {
	Decisions []AccessReviewDecision `json:"decisions" validate:"max=100"`
}

// AccessReviewDecisionResult says what became of one decision.
type AccessReviewDecisionResult struct {
	MemberID string `json:"member_id"`
	Outcome  string `json:"outcome" enums:"kept,changed,needs_single_check,not_found"`
}

// AccessReviewDecisionsResponse has one result per row asked.
type AccessReviewDecisionsResponse struct {
	Data []AccessReviewDecisionResult `json:"data"`
}

// AccessReviewUnchecked is a row nobody checked. It keeps its access.
type AccessReviewUnchecked struct {
	MemberID string `json:"member_id"`
	Kind     string `json:"kind" enums:"person,machine,key"`
	Name     string `json:"name"`
}

// AccessReviewFinished is the frozen review.
type AccessReviewFinished struct {
	Review     AccessReviewInfo        `json:"review"`
	NotChecked []AccessReviewUnchecked `json:"not_checked"`
}

func accessReviewInfo(r *dom.Review) *AccessReviewInfo {
	if r == nil {
		return nil
	}
	return &AccessReviewInfo{ID: r.ID.String(), Status: string(r.Status), StartedAt: r.StartedAt, FinishedAt: r.FinishedAt}
}

// reviewer is the session's organization and person.
func (h *AccessReviewHandler) reviewer(w http.ResponseWriter, r *http.Request) (reviewapp.Reviewer, bool) {
	tid, terr := shared.IDFromString(middleware.GetTenantID(r.Context()))
	uid, uerr := shared.IDFromString(middleware.GetUserID(r.Context()))
	if terr != nil || uerr != nil {
		apierror.Forbidden("Sign in to an organization").WriteJSON(w)
		return reviewapp.Reviewer{}, false
	}
	actx := auditapp.AuditContext{
		TenantID: tid.String(), ActorID: uid.String(),
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}
	if u := middleware.GetLocalUser(r.Context()); u != nil {
		actx.ActorEmail = u.Email()
	}
	return reviewapp.Reviewer{
		TenantID: tid, UserID: uid, Audit: actx,
		Owner: middleware.IsOwner(r.Context()),
	}, true
}

func (h *AccessReviewHandler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dom.ErrNotFound):
		apierror.NotFound("Access review").WriteJSON(w)
	case errors.Is(err, dom.ErrAlreadyOpen):
		apierror.Conflict("A review is already open").WriteJSON(w)
	case errors.Is(err, dom.ErrNoneOpen):
		apierror.Conflict("No review is open").WriteJSON(w)
	case errors.Is(err, dom.ErrNotFinished):
		apierror.Conflict("The review is not finished").WriteJSON(w)
	case errors.Is(err, dom.ErrSelfReview):
		apierror.Forbidden("You cannot review your own access").WriteJSON(w)
	case errors.Is(err, dom.ErrDecisions):
		apierror.BadRequest(`Send 1 to 100 decisions, each "keep"`).WriteJSON(w)
	default:
		h.logger.Error("access review", "error", err)
		apierror.InternalServerError("Access review failed").WriteJSON(w)
	}
}

func accessReviewJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Current returns a page of the open review.
// @Summary      The open access review
// @Description  One page of the open review: who has access, what each can do and sees now, and why to look. Assets of private bug bounty programs the reader is not in are not counted. Owner or administrator with members:read.
// @Tags         Access review
// @Produce      json
// @Param        group   query  string  false  "Rows to list"  Enums(to_check, unchanged)  default(to_check)
// @Param        cursor  query  string  false  "next_cursor of the page before"
// @Success      200  {object}  AccessReviewPage
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/access-reviews/current [get]
func (h *AccessReviewHandler) Current(w http.ResponseWriter, r *http.Request) {
	rv, ok := h.reviewer(w, r)
	if !ok {
		return
	}
	group := r.URL.Query().Get("group")
	if group != "" && group != groupToCheck && group != groupUnchanged {
		apierror.BadRequest("group is to_check or unchanged").WriteJSON(w)
		return
	}
	var after shared.ID
	if c := r.URL.Query().Get("cursor"); c != "" {
		var err error
		if after, err = shared.IDFromString(c); err != nil {
			apierror.BadRequest("Invalid cursor").WriteJSON(w)
			return
		}
	}
	page, err := h.svc.Current(r.Context(), rv, group != groupUnchanged, after)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AccessReviewPage{
		Review: accessReviewInfo(page.Review), LastReview: accessReviewInfo(page.Last),
		Data: make([]AccessReviewRow, 0, len(page.Rows)), Counts: AccessReviewCounts(page.Counts),
	}
	if !page.Next.IsZero() {
		out.NextCursor = page.Next.String()
	}
	for _, row := range page.Rows {
		it := row.Item
		flags := make([]string, len(it.Flags))
		for i, f := range it.Flags {
			flags[i] = string(f)
		}
		out.Data = append(out.Data, AccessReviewRow{
			MemberID: it.MemberID.String(), Kind: string(it.Kind), Name: it.Name, Email: it.Email,
			Can: it.Can, Sees: row.Sees, AI: it.Snapshot.AI, Apps: it.Snapshot.Apps, Keys: it.Snapshot.Keys,
			LastSeen: it.Snapshot.LastSeen, Flags: flags, AccessVersion: it.Version,
			Decision: string(it.Decision), IsSelf: row.IsSelf, Removed: row.Removed,
		})
	}
	accessReviewJSON(w, http.StatusOK, out)
}

// Start opens a review.
// @Summary      Start an access review
// @Tags         Access review
// @Produce      json
// @Success      201  {object}  AccessReviewInfo
// @Failure      403  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/access-reviews [post]
func (h *AccessReviewHandler) Start(w http.ResponseWriter, r *http.Request) {
	rv, ok := h.reviewer(w, r)
	if !ok {
		return
	}
	rev, err := h.svc.Start(r.Context(), rv)
	if err != nil {
		h.fail(w, err)
		return
	}
	accessReviewJSON(w, http.StatusCreated, accessReviewInfo(rev))
}

// Decide keeps rows of the open review.
// @Summary      Keep rows of the open access review
// @Description  Records that the reviewer looked and keeps the access. A row whose access changed since it was read answers "changed"; a row that must be looked at on its own answers "needs_single_check" in a batch. Nobody reviews their own row. Changing or removing access is done on the person, not here.
// @Tags         Access review
// @Accept       json
// @Produce      json
// @Param        body  body  AccessReviewDecisionsRequest  true  "Up to 100 rows"
// @Success      200  {object}  AccessReviewDecisionsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/access-reviews/current/decisions [post]
func (h *AccessReviewHandler) Decide(w http.ResponseWriter, r *http.Request) {
	rv, ok := h.reviewer(w, r)
	if !ok {
		return
	}
	var req AccessReviewDecisionsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	decisions := make([]reviewapp.Decision, len(req.Decisions))
	for i, d := range req.Decisions {
		id, err := shared.IDFromString(d.MemberID)
		if err != nil {
			apierror.BadRequest("Invalid member_id").WriteJSON(w)
			return
		}
		decisions[i] = reviewapp.Decision{MemberID: id, Decision: dom.Decision(d.Decision), AccessVersion: d.AccessVersion}
	}
	results, err := h.svc.Decide(r.Context(), rv, decisions)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AccessReviewDecisionsResponse{Data: make([]AccessReviewDecisionResult, len(results))}
	for i, res := range results {
		out.Data[i] = AccessReviewDecisionResult{MemberID: res.MemberID.String(), Outcome: string(res.Outcome)}
	}
	accessReviewJSON(w, http.StatusOK, out)
}

// Finish freezes the open review.
// @Summary      Finish the open access review
// @Description  Freezes the result and lists the rows nobody checked. They keep their access.
// @Tags         Access review
// @Produce      json
// @Success      200  {object}  AccessReviewFinished
// @Failure      403  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/access-reviews/current/finish [post]
func (h *AccessReviewHandler) Finish(w http.ResponseWriter, r *http.Request) {
	rv, ok := h.reviewer(w, r)
	if !ok {
		return
	}
	rev, unchecked, err := h.svc.Finish(r.Context(), rv)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AccessReviewFinished{Review: *accessReviewInfo(rev), NotChecked: make([]AccessReviewUnchecked, len(unchecked))}
	for i, it := range unchecked {
		out.NotChecked[i] = AccessReviewUnchecked{MemberID: it.MemberID.String(), Kind: string(it.Kind), Name: it.Name}
	}
	accessReviewJSON(w, http.StatusOK, out)
}

// Export downloads a finished review.
// @Summary      Download a finished access review
// @Description  The frozen result as CSV. Needs re-verification; the download is in the audit log.
// @Tags         Access review
// @Produce      text/csv
// @Param        id  path  string  true  "Review ID"
// @Success      200  {string}  string  "CSV"
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/access-reviews/{id}/export [get]
func (h *AccessReviewHandler) Export(w http.ResponseWriter, r *http.Request) {
	rv, ok := h.reviewer(w, r)
	if !ok {
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Access review").WriteJSON(w)
		return
	}
	rev, items, err := h.svc.Export(r.Context(), rv, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="access-review-`+rev.StartedAt.Format(time.DateOnly)+`.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	out := csv.NewWriter(w)
	write := func(cells ...string) {
		for i := range cells {
			cells[i] = safetext.CSVCell(cells[i])
		}
		_ = out.Write(cells)
	}
	write("name", "email", "kind", "can", "sees", "teams", "ai", "flags", "decision", "decided_by", "decided_at")
	for _, it := range items {
		sees, teams := "", ""
		if it.Sees != nil {
			sees, teams = seesText(*it.Sees), strings.Join(it.Sees.Teams, "; ")
		}
		flags := make([]string, len(it.Flags))
		for i, f := range it.Flags {
			flags[i] = string(f)
		}
		decidedAt := ""
		if it.DecidedAt != nil {
			decidedAt = it.DecidedAt.UTC().Format(time.RFC3339)
		}
		write(it.Name, it.Email, string(it.Kind), strings.Join(it.Can, "; "), sees, teams, it.Snapshot.AI,
			strings.Join(flags, "; "), string(it.Decision), it.DecidedByName, decidedAt)
	}
	out.Flush()
}

func seesText(s dom.Sees) string {
	switch {
	case s.Everything:
		return "everything"
	case s.Assets == 0 && s.Findings > 0:
		return strconv.Itoa(s.Findings) + " assigned findings"
	default:
		return strconv.Itoa(s.Assets) + " assets"
	}
}
