package handler

// Who can use AI (docs/specs/ai-access-list.md).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	aiaccessapp "github.com/openctemio/openctem/server/internal/app/aiaccess"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// aiErrAccessRequired: the person is not on the list of who can use AI.
	aiErrAccessRequired apierror.Code = "AI_ACCESS_REQUIRED"
	// aiErrAccessMoved: the search finds another number than was confirmed.
	aiErrAccessMoved apierror.Code = "AI_ACCESS_COUNT_CHANGED"
	// aiErrAccessTooHigh: the caller gives more AI than they have.
	aiErrAccessTooHigh apierror.Code = "AI_ACCESS_LEVEL_TOO_HIGH"
	// aiErrAccessNotAllowed: some entries, or a team that gives AI, are not the
	// caller's to change.
	aiErrAccessNotAllowed apierror.Code = "AI_ACCESS_NOT_ALLOWED"
)

const (
	maxAIAccessPage   = 100
	maxAIAccessSearch = 200
	maxAIAccessBody   = 256 << 10
)

// AIAccessGate says whether a person may use AI now.
type AIAccessGate interface {
	Require(ctx context.Context, tenant, person shared.ID, need aiaccess.Level) error
}

// RequireAIAccess lets a request through when its person may use AI at least
// this far. SECURITY: without a gate, or when the list cannot be read, nobody
// passes. An API key and a connected application count by their person, the key of
// a service account by the person accountable for it.
func RequireAIAccess(gate AIAccessGate, need aiaccess.Level) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			tenant, err := shared.IDFromString(middleware.MustGetTenantID(ctx))
			if err == nil && gate != nil {
				err = gate.Require(ctx, tenant, aiPerson(ctx), need)
			}
			switch {
			case errors.Is(err, aiaccessapp.ErrOwnerRequired):
				apierror.New(http.StatusForbidden, aiErrAccessRequired, aiOwnerRequired).WriteJSON(w)
			case errors.Is(err, aiaccessapp.ErrRequired):
				writeAIAccessRequired(w)
			case err != nil || gate == nil:
				apierror.InternalServerError("Whether you can use AI could not be read. Try again.").WriteJSON(w)
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

// aiOwnerRequired answers the key of a service account whose accountable person
// may not use AI. The owner of an account cannot be changed, so it does not say so.
const aiOwnerRequired = "The person responsible for this service account may not use AI in this organization. " +
	"An administrator can put them on the list of who can use AI. If they have left, somebody who may use AI makes a new service account and key."

// aiPerson is whose AI role a request counts by: who is signed in, or whom an
// API key or a connected application belongs to. For a service account the list
// itself goes on to its owner. Zero: nobody.
func aiPerson(ctx context.Context) shared.ID {
	if id := middleware.GetLocalUserID(ctx); !id.IsZero() {
		return id
	}
	switch middleware.GetAuthProvider(ctx) {
	case middleware.AuthProviderAPIKey, middleware.AuthProviderMCPOAuth:
		if id, err := shared.IDFromString(middleware.GetUserID(ctx)); err == nil {
			return id
		}
	}
	return shared.ID{}
}

func writeAIAccessRequired(w http.ResponseWriter) {
	apierror.New(http.StatusForbidden, aiErrAccessRequired, "You are not on the list of people who can use AI in this organization.").WriteJSON(w)
}

// AIAccessHandler serves the list of who can use AI.
type AIAccessHandler struct {
	svc    *aiaccessapp.Service
	logger *logger.Logger
}

// NewAIAccessHandler creates the handler.
func NewAIAccessHandler(svc *aiaccessapp.Service, log *logger.Logger) *AIAccessHandler {
	return &AIAccessHandler{svc: svc, logger: log}
}

// Gate is what the routes ask; nil without a handler.
func (h *AIAccessHandler) Gate() AIAccessGate {
	if h == nil || h.svc == nil {
		return nil
	}
	return h.svc
}

// AIAccessWay is a group that also gives a person AI.
type AIAccessWay struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role" enums:"use,work"`
}

// AIAccessEntry is one line of the list.
type AIAccessEntry struct {
	Kind   string `json:"kind" enums:"person,group"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email,omitempty"`
	Avatar string `json:"avatar_url,omitempty"`
	// Members is how many people a group gives AI.
	Members *int `json:"members,omitempty"`
	// Active: false for a suspended person or a group that is switched off. The
	// line stays and gives nothing.
	Active bool   `json:"active"`
	Role   string `json:"role" enums:"use,work,none"`
	// External: a person who belongs to another organization.
	External bool `json:"external,omitempty"`
	// Directory: the members of the group come from the company directory.
	Directory bool `json:"directory,omitempty"`
	// AddedBy and AddedAt say who gave the role and when, on the list only.
	AddedBy string     `json:"added_by,omitempty"`
	AddedAt *time.Time `json:"added_at,omitempty"`
	// Through are the groups that give this person AI as well: taking the line
	// away does not end those.
	Through []AIAccessWay `json:"through,omitempty"`
	// CanGiveFindings: the role of the person lets them give findings to AI. On the
	// list only; left out for a group, where it depends on the person.
	CanGiveFindings *bool `json:"can_give_findings,omitempty"`
	// Roles are the roles of the person, those through a group included. On the
	// list only.
	Roles []AIAccessRole `json:"roles,omitempty"`
}

// AIAccessRole names a role of a person.
type AIAccessRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	// System: a built-in role.
	System bool `json:"is_system"`
}

// toAIAccessRole gives a built-in role its shown key. An organization's own
// role keeps the slug it has, whatever that is.
func toAIAccessRole(held aiaccess.Role) AIAccessRole {
	slug := held.Slug
	if held.System {
		slug = rolekey.Shown(slug)
	}
	return AIAccessRole{ID: held.ID.String(), Name: held.Name, Slug: slug, System: held.System}
}

// AIAccessList is a page of the list.
type AIAccessList struct {
	Data    []AIAccessEntry `json:"data"`
	Total   int             `json:"total"`
	Page    int             `json:"page"`
	PerPage int             `json:"per_page"`
	// People is how many people can use AI now, each counted once.
	People int `json:"people"`
	// MissingFromList is how many people could give findings to AI by their role
	// and are not on the list.
	MissingFromList int `json:"missing_from_list"`
	// May is the highest role the caller may give; with none they only take away.
	May string `json:"may" enums:"use,work,none"`
}

func aiAccessFilter(search, kind, role string) (aiaccess.Filter, *apierror.Error) {
	f := aiaccess.Filter{Search: strings.TrimSpace(search), Kind: aiaccess.Kind(kind)}
	if len([]rune(f.Search)) > maxAIAccessSearch {
		return f, apierror.BadRequest("The search is too long")
	}
	if kind != "" && f.Kind != aiaccess.KindPerson && f.Kind != aiaccess.KindGroup {
		return f, apierror.BadRequest("Invalid kind: use person or group")
	}
	if role != "" {
		l, err := aiaccess.ParseLevel(role)
		if err != nil {
			return f, apierror.BadRequest("Invalid role: use use or work")
		}
		f.Level = l
	}
	return f, nil
}

// List handles GET /api/v1/organization/settings/ai/access
// @Summary      List who can use AI
// @Description  The people and groups that can use AI, groups first, then by name. Who is not in it, directly or through a group, cannot, owners and administrators included. Role use: ask, large work, chat, an own AI application. Role work: also, the AI takes what is assigned to the person. Needs ai:access:manage.
// @Tags         AI Settings
// @Produce      json
// @Security     BearerAuth
// @Param        search    query  string  false  "A part of the name or e-mail address"
// @Param        kind      query  string  false  "Only people or only groups"  Enums(person, group)
// @Param        role      query  string  false  "Only this role"  Enums(use, work)
// @Param        page      query  int     false  "Page"
// @Param        per_page  query  int     false  "Entries a page, at most 100"
// @Success      200  {object}  AIAccessList
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai/access [get]
func (h *AIAccessHandler) List(w http.ResponseWriter, r *http.Request) {
	paging, ok := listPageMax(w, r, 50, maxAIAccessPage)
	if !ok {
		return
	}
	q := r.URL.Query()
	f, bad := aiAccessFilter(q.Get("search"), q.Get("kind"), q.Get("role"))
	if bad != nil {
		bad.WriteJSON(w)
		return
	}
	f.Limit, f.Offset = paging.Limit(), paging.Offset()
	tenant, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		h.fail(w, err)
		return
	}
	page, err := h.svc.List(r.Context(), tenant, f)
	if err != nil {
		h.fail(w, err)
		return
	}
	may, err := h.mayGive(r.Context(), tenant)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIAccessList{
		Data: make([]AIAccessEntry, 0, len(page.Entries)), Total: page.Total, People: page.People, Page: paging.Page, PerPage: paging.PerPage,
		MissingFromList: page.Missing, May: aiRoleName(may),
	}
	for _, e := range page.Entries {
		it := aiAccessEntry(e)
		if e.Subject.Kind == aiaccess.KindPerson {
			it.CanGiveFindings = &e.GivesFindings
			for _, held := range e.Roles {
				it.Roles = append(it.Roles, toAIAccessRole(held))
			}
		}
		out.Data = append(out.Data, it)
	}
	writeJSON(w, http.StatusOK, out)
}

// mayGive is the highest level the caller may give: everything for owners and
// administrators, else at most their own.
func (h *AIAccessHandler) mayGive(ctx context.Context, tenant shared.ID) (aiaccess.Level, error) {
	if middleware.IsAdmin(ctx) {
		return aiaccess.Work, nil
	}
	return h.svc.LevelOf(ctx, tenant, aiPerson(ctx))
}

// aiRoleNone is the level "none" as the API writes it.
const aiRoleNone = "none"

// aiRoleName is the level as the API writes it.
func aiRoleName(l aiaccess.Level) string {
	if l == aiaccess.None {
		return aiRoleNone
	}
	return string(l)
}

func aiAccessEntry(e aiaccess.Entry) AIAccessEntry {
	it := AIAccessEntry{
		Kind: string(e.Subject.Kind), ID: e.Subject.ID.String(), Name: e.Name, Email: e.Email, Avatar: e.Avatar,
		Active: e.Active, Role: aiRoleName(e.Level), External: e.External, Directory: e.Directory, AddedBy: e.AddedBy,
	}
	if !e.AddedAt.IsZero() {
		it.AddedAt = &e.AddedAt
	}
	if e.Subject.Kind == aiaccess.KindGroup {
		it.Members = &e.Members
	}
	for _, w := range e.Through {
		it.Through = append(it.Through, AIAccessWay{ID: w.Group.String(), Name: w.Name, Role: string(w.Level)})
	}
	return it
}

// AIAccessCandidates are people and groups to choose from.
type AIAccessCandidates struct {
	Data []AIAccessEntry `json:"data"`
	// Total is how many the search finds; Data holds the first 50.
	Total int `json:"total"`
}

// Candidates handles GET /api/v1/organization/settings/ai/access/candidates
// @Summary      Search people and groups to give AI
// @Description  The members and active groups of the organization that can be put on the list of who can use AI, with the role they have now (none when they are not on it). Groups first, then by name; the first 50. Needs ai:access:manage.
// @Tags         AI Settings
// @Produce      json
// @Security     BearerAuth
// @Param        search  query  string  false  "A part of the name or e-mail address"
// @Success      200  {object}  AIAccessCandidates
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai/access/candidates [get]
func (h *AIAccessHandler) Candidates(w http.ResponseWriter, r *http.Request) {
	f, bad := aiAccessFilter(r.URL.Query().Get("search"), "", "")
	if bad != nil {
		bad.WriteJSON(w)
		return
	}
	tenant, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		h.fail(w, err)
		return
	}
	found, total, err := h.svc.Candidates(r.Context(), tenant, f.Search)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIAccessCandidates{Data: make([]AIAccessEntry, len(found)), Total: total}
	for i, e := range found {
		out.Data[i] = aiAccessEntry(e)
	}
	writeJSON(w, http.StatusOK, out)
}

// AIAccessRecentUsers are people who used AI and cannot use it now.
type AIAccessRecentUsers struct {
	Data []AIAccessRecentUser `json:"data"`
}

// AIAccessRecentUser is a person who can be put on the list.
type AIAccessRecentUser struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Avatar string `json:"avatar_url,omitempty"`
}

// RecentUsers handles GET /api/v1/organization/settings/ai/access/recent-users
// @Summary      List who used AI lately and cannot now
// @Description  The members who used AI in the last 30 days and are not on the list of who can, who used it last first: the people to choose from after an upgrade. At most 1,000. Needs ai:access:manage.
// @Tags         AI Settings
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIAccessRecentUsers
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai/access/recent-users [get]
func (h *AIAccessHandler) RecentUsers(w http.ResponseWriter, r *http.Request) {
	tenant, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		h.fail(w, err)
		return
	}
	people, err := h.svc.Lately(r.Context(), tenant)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIAccessRecentUsers{Data: make([]AIAccessRecentUser, len(people))}
	for i, p := range people {
		out.Data[i] = AIAccessRecentUser{ID: p.Subject.ID.String(), Name: p.Name, Email: p.Email, Avatar: p.Avatar}
	}
	writeJSON(w, http.StatusOK, out)
}

// AIAccessNotListed is who is not on the list of who can use AI. Data holds the
// first 1,000 by name.
type AIAccessNotListed struct {
	Data  []AIAccessRecentUser `json:"data"`
	Total int                  `json:"total"`
	// Holders is how many people hold the role that was asked for.
	Holders *int `json:"holders,omitempty"`
}

// NotListed handles GET /api/v1/organization/settings/ai/access/not-listed
// @Summary      List who is missing on the list of who can use AI
// @Description  The members whose role lets them give findings to AI and who are not on the list, by name. With role, everybody who holds this role and is not on the list, and how many hold it. Needs ai:access:manage.
// @Tags         AI Settings
// @Produce      json
// @Security     BearerAuth
// @Param        role  query  string  false  "Only people who hold this role (its id)"
// @Success      200  {object}  AIAccessNotListed
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai/access/not-listed [get]
func (h *AIAccessHandler) NotListed(w http.ResponseWriter, r *http.Request) {
	var role *shared.ID
	if v := r.URL.Query().Get("role"); v != "" {
		id, err := shared.IDFromString(v)
		if err != nil {
			apierror.BadRequest("Invalid role").WriteJSON(w)
			return
		}
		role = &id
	}
	tenant, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		h.fail(w, err)
		return
	}
	found, err := h.svc.NotListed(r.Context(), tenant, role)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIAccessNotListed{Data: make([]AIAccessRecentUser, len(found.People)), Total: found.Total}
	for i, p := range found.People {
		out.Data[i] = AIAccessRecentUser{ID: p.Subject.ID.String(), Name: p.Name, Email: p.Email, Avatar: p.Avatar}
	}
	if role != nil {
		out.Holders = &found.Holders
	}
	writeJSON(w, http.StatusOK, out)
}

// AIAccessSubject is a person or a group.
type AIAccessSubject struct {
	Kind string `json:"kind" enums:"person,group"`
	ID   string `json:"id"`
}

// AIAccessSearch is a search of the list.
type AIAccessSearch struct {
	Search string `json:"search,omitempty"`
	Kind   string `json:"kind,omitempty" enums:"person,group"`
	Role   string `json:"role,omitempty" enums:"use,work"`
}

// AIAccessChangeRequest gives one role to the people and groups in Entries, or to
// everything Matching finds on the list when that is still Expected many.
type AIAccessChangeRequest struct {
	Role     string            `json:"role" enums:"use,work,none"`
	Entries  []AIAccessSubject `json:"entries,omitempty"`
	Matching *AIAccessSearch   `json:"matching,omitempty"`
	Expected int               `json:"expected,omitempty"`
}

// AIAccessChanged is how many people and groups have another role now.
type AIAccessChanged struct {
	Changed int `json:"changed"`
}

// AIAccessCountDetails is how many the search finds now.
type AIAccessCountDetails struct {
	Found int `json:"found"`
}

// Change handles PATCH /api/v1/organization/settings/ai/access
// @Summary      Change who can use AI
// @Description  Gives people and groups the role use or work, or takes them off the list with none: up to 1,000 at once, all or none. Name them in entries, or send matching with the search and the number the person confirmed in expected; 409 AI_ACCESS_COUNT_CHANGED when it finds another number now. Taking a person off does not end what a group gives them. Owners and administrators, on the list or not. Somebody else with ai:access:manage gives at most the role they have (403 AI_ACCESS_LEVEL_TOO_HIGH) and changes neither themselves nor an owner or administrator, nor gives AI to a directory group, their own group or a group with an owner or administrator: one such entry refuses everything (403 AI_ACCESS_NOT_ALLOWED).
// @Tags         AI Settings
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body  AIAccessChangeRequest  true  "Who, and which role"
// @Success      200  {object}  AIAccessChanged
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /organization/settings/ai/access [patch]
func (h *AIAccessHandler) Change(w http.ResponseWriter, r *http.Request) {
	var req AIAccessChangeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAIAccessBody)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	in := aiaccessapp.ChangeInput{Expected: req.Expected}
	if req.Role != aiRoleNone {
		l, err := aiaccess.ParseLevel(req.Role)
		if err != nil {
			apierror.BadRequest("Invalid role: use use, work or none").WriteJSON(w)
			return
		}
		in.Level = l
	}
	if req.Matching != nil {
		f, bad := aiAccessFilter(req.Matching.Search, req.Matching.Kind, req.Matching.Role)
		if bad != nil {
			bad.WriteJSON(w)
			return
		}
		in.Matching = &f
	}
	for _, e := range req.Entries {
		id, err := shared.IDFromString(e.ID)
		k := aiaccess.Kind(e.Kind)
		if err != nil || (k != aiaccess.KindPerson && k != aiaccess.KindGroup) {
			apierror.BadRequest("Invalid entry: use a person or a group and its id").WriteJSON(w)
			return
		}
		in.Who = append(in.Who, aiaccess.Subject{Kind: k, ID: id})
	}
	n, err := h.svc.Change(r.Context(), configAuditContext(r), in)
	var no *aiaccess.NotAllowedError
	if errors.As(err, &no) {
		writeAIAccessNotAllowed(w, r, no)
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AIAccessChanged{Changed: n})
}

// AIAccessOwn says how far the caller may use AI.
type AIAccessOwn struct {
	Role string `json:"role" enums:"use,work,none"`
	// CanChange: the caller may give others AI. Only owners and administrators may
	// also give it to themselves.
	CanChange bool `json:"can_change"`
	// Ask names up to three people who can give it; left out when the caller has
	// it or can change it.
	Ask []string `json:"ask,omitempty"`
}

// Own handles GET /api/v1/me/ai-access
// @Summary      See whether you can use AI
// @Description  How far the caller may use AI in this organization, and, when not at all, who can give it.
// @Tags         AI Settings
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIAccessOwn
// @Router       /me/ai-access [get]
func (h *AIAccessHandler) Own(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenant, err := shared.IDFromString(middleware.MustGetTenantID(ctx))
	if err != nil {
		h.fail(w, err)
		return
	}
	l, err := h.svc.LevelOf(ctx, tenant, aiPerson(ctx))
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIAccessOwn{Role: aiRoleName(l), CanChange: middleware.IsAdmin(ctx) ||
		l != aiaccess.None && middleware.HasPermission(ctx, permission.AIAccessManage.String())}
	if l == aiaccess.None {
		if !out.CanChange {
			if out.Ask, err = h.svc.Givers(ctx, tenant); err != nil {
				h.fail(w, err)
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// AIAccessNotAllowedDetails is how many entries the caller may not change.
type AIAccessNotAllowedDetails struct {
	NotAllowed int `json:"not_allowed"`
	All        int `json:"all"`
	// Reasons counts them by reason (yourself, administrator, directory_group,
	// own_group, administrator_group), for a caller who may see all people and groups.
	Reasons map[aiaccess.Reason]int `json:"reasons,omitempty"`
}

// writeAIAccessNotAllowed answers a change that was refused as a whole. SECURITY:
// why an entry is refused says something about it (that it is an administrator),
// so only somebody who may see the people and the groups anyway reads the reasons.
func writeAIAccessNotAllowed(w http.ResponseWriter, r *http.Request, no *aiaccess.NotAllowedError) {
	if no.TooHigh {
		apierror.New(http.StatusForbidden, aiErrAccessTooHigh, "You cannot give more AI than you have yourself. Nothing was changed.").WriteJSON(w)
		return
	}
	out := AIAccessNotAllowedDetails{NotAllowed: no.Refused, All: no.All}
	if ctx := r.Context(); middleware.HasPermission(ctx, permission.MembersRead.String()) && middleware.HasPermission(ctx, permission.GroupsRead.String()) {
		out.Reasons = no.Reasons
	}
	apierror.New(http.StatusForbidden, aiErrAccessNotAllowed,
		fmt.Sprintf("You may not change %d of these %d people and groups. Nothing was changed.", no.Refused, no.All)).WithDetails(out).WriteJSON(w)
}

// AIAccessAskDetails names up to three people who may do it.
type AIAccessAskDetails struct {
	Ask []string `json:"ask"`
}

// writeTeamGivesAI refuses adding somebody to a team that gives AI, and says whom
// to ask.
func writeTeamGivesAI(w http.ResponseWriter, no *accesscontrol.TeamGivesAIError) {
	who := "an owner or administrator"
	var ask []string
	if no != nil && len(no.Ask) > 0 {
		ask, who = no.Ask, strings.Join(no.Ask, ", ")
	}
	e := apierror.New(http.StatusForbidden, aiErrAccessNotAllowed, "Whoever is in this team can use AI, and you may not give that. Nothing was changed. Ask "+who+".")
	if ask != nil {
		e = e.WithDetails(AIAccessAskDetails{Ask: ask})
	}
	e.WriteJSON(w)
}

func (h *AIAccessHandler) fail(w http.ResponseWriter, err error) {
	var moved *aiaccessapp.MovedError
	if errors.As(err, &moved) {
		apierror.New(http.StatusConflict, aiErrAccessMoved, "The list has changed meanwhile. Check it and choose again.").
			WithDetails(AIAccessCountDetails{Found: moved.Now}).WriteJSON(w)
		return
	}
	apierror.WriteServiceError(w, h.logger, err, "Person or group")
}
