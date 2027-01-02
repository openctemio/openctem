package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

// maxSSODraftBody bounds the body of a setup write.
const maxSSODraftBody = 16 << 10

// OrganizationSSODraftValues are the values of the organization's own
// application. A field that is not listed is refused: nothing that says where
// to send people, or who gets in, is taken from a request.
type OrganizationSSODraftValues struct {
	ClientID string `json:"client_id"`
	// ClientSecret may be left out on an edit that changes neither the client
	// id nor the directory.
	ClientSecret string `json:"client_secret,omitempty"`
	// DirectoryID is for Microsoft Entra ID only.
	DirectoryID string `json:"directory_id,omitempty"`
	// ClientSecretExpiresOn is a date (YYYY-MM-DD), for Microsoft Entra ID.
	ClientSecretExpiresOn *string `json:"client_secret_expires_on,omitempty"`
}

// OrganizationSSOCreateDraftRequest starts a setup.
type OrganizationSSOCreateDraftRequest struct {
	// Provider is entra_id or google_workspace.
	Provider string `json:"provider"`
	OrganizationSSODraftValues
}

// OrganizationSSOEditDraftRequest saves the setup read at Revision.
type OrganizationSSOEditDraftRequest struct {
	OrganizationSSODraftValues
	Revision int `json:"revision"`
}

// OrganizationSSORevisionRequest names the revision an act is about.
type OrganizationSSORevisionRequest struct {
	Revision int `json:"revision"`
}

// OrganizationSSOTurnOnRequest turns a setup on.
type OrganizationSSOTurnOnRequest struct {
	Revision int `json:"revision"`
	// Seen is the value the review answered.
	Seen string `json:"seen"`
	// TOTP is the code of the authenticator app.
	TOTP string `json:"totp"`
	// SetUp: totp is the first code of the authenticator being set up.
	SetUp bool `json:"set_up,omitempty"`
}

// OrganizationSSOTurnOnResponse is what turning a setup on did.
type OrganizationSSOTurnOnResponse struct {
	// Connection is null when refused is set.
	Connection *OrganizationSSOConnection `json:"connection"`
	// AuthenticatorActivated: the authenticator now counts in this
	// organization because of this call.
	AuthenticatorActivated bool `json:"authenticator_activated,omitempty"`
	// RecoveryCodes are those of an authenticator this call turned on; one the
	// account already had gets none. They are not shown again.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
	// Refused is the error code of a refusal that came after the
	// authenticator was activated.
	Refused string `json:"refused,omitempty"`
}

// OrganizationSSOReviewResponse is what an owner is shown before turning a
// setup on.
type OrganizationSSOReviewResponse struct {
	ID                    string                    `json:"id"`
	Provider              string                    `json:"provider"`
	ClientID              string                    `json:"client_id"`
	DirectoryID           string                    `json:"directory_id"`
	ClientSecretExpiresOn *string                   `json:"client_secret_expires_on"`
	Revision              int                       `json:"revision"`
	PreparedBy            OrganizationSSOPerson     `json:"prepared_by"`
	PreparedAt            time.Time                 `json:"prepared_at"`
	Test                  *OrganizationSSODraftTest `json:"test"`
	// Replaces is the client id of the connection turning on would change.
	Replaces *string `json:"replaces"`
	// Kept is what that connection has and keeps: null when there is none.
	Kept        *OrganizationSSOKept     `json:"kept"`
	Members     int                      `json:"members"`
	SSORequired bool                     `json:"sso_required"`
	NewPeople   OrganizationSSONewPeople `json:"new_people"`
	// Seen is sent back with the turn-on.
	Seen string `json:"seen"`
}

// OrganizationSSOKept is what a replaced connection has and keeps.
type OrganizationSSOKept struct {
	// Domains are the e-mail domains it lets in.
	Domains []string `json:"domains"`
	// AutoProvision: it lets people of those domains in without an invitation.
	AutoProvision bool        `json:"auto_provision"`
	Role          rolekey.Key `json:"role" swaggertype:"string"`
	// On: it is on now. Turning the setup on turns it on.
	On bool `json:"on"`
}

// OrganizationSSOPerson is a member with the role they have now.
type OrganizationSSOPerson struct {
	Name string      `json:"name"`
	Role rolekey.Key `json:"role" swaggertype:"string"`
}

// OrganizationSSONewPeople are the domains whose people would get in without
// being invited; no domain means nobody new.
type OrganizationSSONewPeople struct {
	Domains []string    `json:"domains"`
	Role    rolekey.Key `json:"role" swaggertype:"string"`
}

// decodeSSOBody reads exactly one JSON object with known fields only.
func decodeSSOBody(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSSODraftBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(into)
	if err == nil {
		if _, more := dec.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("more than one value")
		}
	}
	if err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	return true
}

func (v OrganizationSSODraftValues) input(w http.ResponseWriter, provider string) (ownersso.DraftInput, bool) {
	out := ownersso.DraftInput{
		Provider: provider, ClientID: v.ClientID, ClientSecret: v.ClientSecret, DirectoryID: v.DirectoryID,
	}
	if v.ClientSecretExpiresOn != nil && *v.ClientSecretExpiresOn != "" {
		day, err := time.Parse(time.DateOnly, *v.ClientSecretExpiresOn)
		if err != nil {
			apierror.New(http.StatusBadRequest, apierror.CodeValidationFailed,
				"the expiry date of the client secret is a date, as YYYY-MM-DD").WriteJSON(w)
			return out, false
		}
		out.SecretExpiresOn = &day
	}
	return out, true
}

// draftRequest reads who asks and which setup.
func (h *OrganizationSSOHandler) draftRequest(w http.ResponseWriter, r *http.Request) (ownersso.Actor, shared.ID, bool) {
	a, ok := h.actor(w, r)
	if !ok {
		return a, shared.ID{}, false
	}
	id, err := shared.IDFromString(r.PathValue("draft_id"))
	if err != nil {
		apierror.NotFound("Setup").WriteJSON(w)
		return a, shared.ID{}, false
	}
	return a, id, true
}

// CreateDraft handles POST /api/v1/organization/settings/sso/drafts.
// @Summary Prepare a sign-in connection
// @Tags Tenants
// @Accept json
// @Produce json
// @Param request body OrganizationSSOCreateDraftRequest true "The application of the organization"
// @Success 201 {object} OrganizationSSODraft
// @Failure 400 {object} apierror.Error
// @Failure 403 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts [post]
func (h *OrganizationSSOHandler) CreateDraft(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(w, r)
	if !ok {
		return
	}
	var req OrganizationSSOCreateDraftRequest
	if !decodeSSOBody(w, r, &req) {
		return
	}
	in, ok := req.input(w, req.Provider)
	if !ok {
		return
	}
	d, err := h.svc.Prepare(r.Context(), a, in, selfAuditContext(r))
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, toOrganizationSSODraft(*d))
}

// EditDraft handles PUT /api/v1/organization/settings/sso/drafts/{draft_id}.
// @Summary Change a prepared sign-in connection
// @Tags Tenants
// @Accept json
// @Produce json
// @Param draft_id path string true "Setup ID"
// @Param request body OrganizationSSOEditDraftRequest true "The application, and the revision that was read"
// @Success 200 {object} OrganizationSSODraft
// @Failure 400 {object} apierror.Error
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts/{draft_id} [put]
func (h *OrganizationSSOHandler) EditDraft(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.draftRequest(w, r)
	if !ok {
		return
	}
	var req OrganizationSSOEditDraftRequest
	if !decodeSSOBody(w, r, &req) {
		return
	}
	in, ok := req.input(w, "")
	if !ok {
		return
	}
	d, err := h.svc.Edit(r.Context(), a, id, req.Revision, in, selfAuditContext(r))
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, toOrganizationSSODraft(*d))
}

// DiscardDraft handles DELETE /api/v1/organization/settings/sso/drafts/{draft_id}.
// @Summary Discard a prepared sign-in connection
// @Tags Tenants
// @Produce json
// @Param draft_id path string true "Setup ID"
// @Param revision query int true "The revision that was read"
// @Success 204
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts/{draft_id} [delete]
func (h *OrganizationSSOHandler) DiscardDraft(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.draftRequest(w, r)
	if !ok {
		return
	}
	revision, err := strconv.Atoi(r.URL.Query().Get("revision"))
	if err != nil {
		apierror.BadRequest("Say which revision to discard").WriteJSON(w)
		return
	}
	if err := h.svc.Discard(r.Context(), a, id, revision, selfAuditContext(r)); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// StartDraftTest handles POST /api/v1/organization/settings/sso/drafts/{draft_id}/tests.
// @Summary Start a test sign-in of a prepared connection
// @Tags Tenants
// @Accept json
// @Produce json
// @Param draft_id path string true "Setup ID"
// @Param request body OrganizationSSORevisionRequest true "The revision to test"
// @Success 201 {object} authapp.SSOTestStart
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Failure 429 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts/{draft_id}/tests [post]
func (h *OrganizationSSOHandler) StartDraftTest(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.draftRequest(w, r)
	if !ok {
		return
	}
	var req OrganizationSSORevisionRequest
	if !decodeSSOBody(w, r, &req) {
		return
	}
	start, err := h.svc.StartTest(r.Context(), a, id, req.Revision, h.svc.AppURL())
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, start)
}

// DraftTestResult handles GET /api/v1/organization/settings/sso/draft-tests/{test_id}.
// @Summary Read a test sign-in of a prepared connection
// @Description Only the person who started the test reads it.
// @Tags Tenants
// @Produce json
// @Param test_id path string true "Test ID"
// @Success 200 {object} authapp.SSOTestResult
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/draft-tests/{test_id} [get]
func (h *OrganizationSSOHandler) DraftTestResult(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(w, r)
	if !ok {
		return
	}
	res, err := h.svc.TestResult(r.Context(), a, r.PathValue("test_id"))
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

// Review handles GET /api/v1/organization/settings/sso/drafts/{draft_id}/review.
// @Summary What turning a prepared connection on would do
// @Tags Tenants
// @Produce json
// @Param draft_id path string true "Setup ID"
// @Success 200 {object} OrganizationSSOReviewResponse
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts/{draft_id}/review [get]
func (h *OrganizationSSOHandler) Review(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.draftRequest(w, r)
	if !ok {
		return
	}
	v, err := h.svc.Review(r.Context(), a, id)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, toOrganizationSSOReview(v))
}

func toOrganizationSSOReview(v *ssodraft.Review) OrganizationSSOReviewResponse {
	out := OrganizationSSOReviewResponse{
		ID: v.DraftID.String(), Provider: string(v.Provider), ClientID: v.ClientID, DirectoryID: v.DirectoryID,
		ClientSecretExpiresOn: formatDate(v.SecretExpiresOn), Revision: v.Revision,
		PreparedBy: OrganizationSSOPerson{Name: v.PreparedBy, Role: rolekey.Key(v.PreparedByRole)}, PreparedAt: v.PreparedAt,
		Members: v.Members, SSORequired: v.SSORequired, Seen: v.Seen(),
		NewPeople: OrganizationSSONewPeople{Domains: v.NewPeopleDomains, Role: rolekey.Key(v.NewPeopleRole)},
	}
	if out.NewPeople.Domains == nil {
		out.NewPeople.Domains = []string{}
	}
	if v.Replaces != "" {
		out.Replaces = &v.Replaces
		out.Kept = &OrganizationSSOKept{
			Domains: append([]string{}, v.KeptDomains...), AutoProvision: v.KeptAutoProvision,
			Role: rolekey.Key(v.KeptRole), On: v.KeptOn,
		}
	}
	if t := v.Test; !t.At.IsZero() {
		out.Test = &OrganizationSSODraftTest{
			Status: string(authapp.SSOTestPassed), By: t.By, Account: t.Account, At: t.At,
			ExpiresAt: ssodraft.Test{At: t.At}.ExpiresAt(),
		}
		if t.WorkspaceDomain != "" {
			out.Test.WorkspaceDomain = &t.WorkspaceDomain
		}
	}
	return out
}

// SendBack handles POST /api/v1/organization/settings/sso/drafts/{draft_id}/reject.
// @Summary Return a prepared connection to whoever prepared it
// @Tags Tenants
// @Accept json
// @Produce json
// @Param draft_id path string true "Setup ID"
// @Param request body OrganizationSSORevisionRequest true "The revision that was read"
// @Success 200 {object} OrganizationSSODraft
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts/{draft_id}/reject [post]
func (h *OrganizationSSOHandler) SendBack(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.draftRequest(w, r)
	if !ok {
		return
	}
	var req OrganizationSSORevisionRequest
	if !decodeSSOBody(w, r, &req) {
		return
	}
	d, err := h.svc.SendBack(r.Context(), a, id, req.Revision, selfAuditContext(r))
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, toOrganizationSSODraft(*d))
}

// TurnOn handles POST /api/v1/organization/settings/sso/drafts/{draft_id}/turn-on.
// @Summary Turn a prepared sign-in connection on
// @Description An owner only, with the code of their authenticator app in the body. With set_up the code is the first one of the authenticator being set up, which the call turns on first.
// @Tags Tenants
// @Accept json
// @Produce json
// @Param draft_id path string true "Setup ID"
// @Param request body OrganizationSSOTurnOnRequest true "What was reviewed, and the authenticator code"
// @Success 200 {object} OrganizationSSOTurnOnResponse
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Failure 429 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/drafts/{draft_id}/turn-on [post]
func (h *OrganizationSSOHandler) TurnOn(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.draftRequest(w, r)
	if !ok {
		return
	}
	var req OrganizationSSOTurnOnRequest
	if !decodeSSOBody(w, r, &req) {
		return
	}
	actx := selfAuditContext(r)
	actx.TenantID = a.TenantID.String()
	in := ownersso.TurnOnInput{Revision: req.Revision, Seen: req.Seen, TOTP: req.TOTP, SetUp: req.SetUp}
	if req.SetUp {
		in.SetupToken = setupTokenFromCookie(r, mfaSetupCookie, h.secureCookies)
	}
	done, err := h.svc.TurnOn(r.Context(), a, id, in, actx)
	if err != nil {
		h.writeError(w, err)
		return
	}
	if done.Activated {
		setSetupTokenCookie(w, mfaSetupCookie, "", 0, h.secureCookies)
	}
	out := OrganizationSSOTurnOnResponse{AuthenticatorActivated: done.Activated, RecoveryCodes: done.RecoveryCodes}
	if done.Refused != nil {
		out.Refused = h.errorCode(done.Refused)
	}
	if done.Connection != nil {
		view := toOrganizationSSOConnection(*done.Connection)
		out.Connection = &view
	}
	writeNoStoreJSON(w, http.StatusOK, out)
}

// errorCode is the code writeError would answer err with.
func (h *OrganizationSSOHandler) errorCode(err error) string {
	answer := &heldAnswer{header: http.Header{}}
	h.writeError(answer, err)
	var body struct {
		Code string `json:"code"`
	}
	if jerr := json.Unmarshal(answer.body.Bytes(), &body); jerr != nil || body.Code == "" {
		return string(apierror.CodeInternalError)
	}
	return body.Code
}

// heldAnswer keeps an answer instead of sending it.
type heldAnswer struct {
	header http.Header
	body   bytes.Buffer
}

func (a *heldAnswer) Header() http.Header         { return a.header }
func (a *heldAnswer) Write(b []byte) (int, error) { return a.body.Write(b) }
func (a *heldAnswer) WriteHeader(int)             {}

// writeDraftError answers the refusals of preparing, testing and turning on. It
// reports false for an error it does not name.
func writeDraftError(w http.ResponseWriter, err error) bool {
	var (
		exists  *ownersso.DraftExists
		value   *ownersso.ValidationError
		factor  *ownersso.TwoFactorNeeded
		refusal *apierror.Error
	)
	switch {
	case errors.Is(err, ssodraft.ErrNotFound), errors.Is(err, authapp.ErrSSOTestNotFound):
		refusal = apierror.NotFound("Setup")
	case errors.As(err, &exists):
		refusal = apierror.FromCode(apierror.CodeDraftExists).
			WithDetails(map[string]string{"draft_id": exists.ID.String()})
	case errors.As(err, &value):
		refusal = apierror.New(http.StatusBadRequest, apierror.CodeValidationFailed, value.Message)
	case errors.As(err, &factor):
		refusal = apierror.FromCode(apierror.CodeTwoFactorNeeded).WithDetails(toOrganizationSSOTurnOn(
			ownersso.TurnOn{TurnOnWay: factor.Way, AnotherOwnerCan: factor.AnotherOwnerCan}))
	case errors.Is(err, ssodraft.ErrChanged):
		refusal = apierror.FromCode(apierror.CodeDraftChanged)
	case errors.Is(err, ssodraft.ErrOwnTestNeeded):
		refusal = apierror.FromCode(apierror.CodeTestNeeded).WithDetails(map[string]string{"by": "you"})
	case errors.Is(err, ssodraft.ErrTestNeeded):
		refusal = apierror.FromCode(apierror.CodeTestNeeded)
	case errors.Is(err, ssodraft.ErrSecretExpired):
		refusal = apierror.FromCode(apierror.CodeClientSecretExpired)
	case errors.Is(err, ssodraft.ErrOtherDirectory):
		refusal = apierror.FromCode(apierror.CodeOtherDirectory)
	case errors.Is(err, ssodraft.ErrChangeWaiting):
		refusal = apierror.FromCode(apierror.CodeSSOChangeWaiting)
	case errors.Is(err, ssolock.ErrLocked):
		refusal = apierror.FromCode(apierror.CodeSSOLocked)
	case errors.Is(err, ownersso.ErrNoPublicAddress):
		refusal = apierror.Conflict("The public address of the app is not set. The platform administrator sets APP_URL.")
	case errors.Is(err, authapp.ErrSSOInvalidRedirectURI):
		refusal = apierror.Conflict("Sign-in does not accept the public address of the app. The platform administrator checks APP_URL.")
	default:
		return WriteLimitError(w, err) || WriteFeatureDenied(w, err)
	}
	refusal.WriteJSON(w)
	return true
}
