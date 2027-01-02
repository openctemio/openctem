// Package apierror provides standardized API error handling.
// These error types can be used across all API handlers for consistent error responses.
package apierror

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Code represents an error code.
type Code string

// Standard error codes.
const (
	CodeBadRequest   Code = "BAD_REQUEST"
	CodeUnauthorized Code = "UNAUTHORIZED"
	CodeForbidden    Code = "FORBIDDEN"
	// CodeModuleNotEnabled is a 403 raised specifically by the per-tenant
	// module gate (RequireModule) when a tenant has disabled the module a route
	// belongs to. It is distinct from CodeForbidden (an RBAC/permission denial)
	// so the client can treat it as an expected "feature off" empty state —
	// e.g. suppress the error toast — rather than a real access-control failure.
	CodeModuleNotEnabled    Code = "MODULE_NOT_ENABLED"
	CodeNotFound            Code = "NOT_FOUND"
	CodeConflict            Code = "CONFLICT"
	CodeUnprocessableEntity Code = "UNPROCESSABLE_ENTITY"
	CodeInternalError       Code = "INTERNAL_ERROR"
	CodeServiceUnavailable  Code = "SERVICE_UNAVAILABLE"
	// CodeQueryTimeout is a 503 for a list or count read that ran past its
	// statement timeout: the request is valid, but too broad to answer in
	// time; narrowing the filter or search helps, retrying as is may not.
	CodeQueryTimeout Code = "QUERY_TIMEOUT"
	// CodeViaLabelsUnavailable is a 503 for a read whose agent labels cannot
	// be loaded: showing the records without them would pass an AI agent's
	// work off as a person's.
	CodeViaLabelsUnavailable Code = "VIA_LABELS_UNAVAILABLE"
	CodeValidationFailed     Code = "VALIDATION_FAILED"
	CodeRateLimitExceeded    Code = "RATE_LIMIT_EXCEEDED"
	// CodeUpstreamError is a 502: a service the request depends on (e.g. a
	// template source's server) failed or refused it.
	CodeUpstreamError Code = "UPSTREAM_ERROR"
	// CodeMFAEnrollmentRequired is a 403 from token exchange/refresh when the
	// tenant requires two-factor authentication and the user has not set it
	// up. The client leads the person to the set-up page for it.
	CodeMFAEnrollmentRequired Code = "MFA_ENROLLMENT_REQUIRED"
	// CodeTwoFactorSetUpYoursFirst is a 409 for a stricter two-factor rule
	// that would refuse the person who saves it: nothing is stored.
	CodeTwoFactorSetUpYoursFirst Code = "TWO_FACTOR_SET_UP_YOURS_FIRST"
	// CodeReauthRequired is a 403 when an action needs a recent password
	// sign-in (starting two-factor enrollment from an old session).
	CodeReauthRequired Code = "REAUTH_REQUIRED"
	// CodeMFARequiredByPolicy is a 409 when a person tries to turn off their
	// own two-factor authentication while an organization or the platform
	// requires it. Details name who requires it (organizations, platform).
	CodeMFARequiredByPolicy Code = "MFA_REQUIRED_BY_POLICY"
	// CodeTenantRequired is a 401 for a signed-in person with no
	// organization calling a route outside the account allow-list
	// (docs/architecture/tenantless-account-space.md). Exchanging the
	// refresh token does not help: the person must join or create one.
	CodeTenantRequired Code = "TENANT_REQUIRED"
	// CodeApprovalRequired is a 403 for a change that only an approver may
	// make (e.g. marking a finding false positive). Distinct from
	// CodeForbidden so the UI can explain the approval workflow instead of
	// showing a generic permission error.
	CodeApprovalRequired Code = "APPROVAL_REQUIRED"
	// CodeSoleOwnerCannotLeave is a 409 when the only owner of an
	// organization tries to leave it: somebody else must become an owner
	// first, or the organization must be deleted.
	CodeSoleOwnerCannotLeave Code = "SOLE_OWNER_CANNOT_LEAVE"
	// CodeLeaveNeedsReassignment is a 409 when a person who still owns work
	// in an organization tries to leave it: an administrator offboards them
	// and reassigns that work.
	CodeLeaveNeedsReassignment Code = "LEAVE_NEEDS_REASSIGNMENT"
	// CodeInvalidFilter is a 400 for a list, stats, search or export filter
	// that does not parse against the resource's field registry (RFC-048).
	// Details name each bad param or JSON path.
	CodeInvalidFilter Code = "INVALID_FILTER"
	// CodeInvalidInclude is a 400 for an include= value the resource does
	// not offer, a nested one, or too many (internal/infra/http/include).
	CodeInvalidInclude Code = "INVALID_INCLUDE"
	// CodeInvalidQuery is a 400 for a custom query that does not parse or
	// does not check against its entity (pkg/querylang). Details carry the
	// byte range, line and column of each problem.
	CodeInvalidQuery Code = "INVALID_QUERY"
	// CodeSelectionChanged is a 409 for a bulk change by filter whose
	// filter, recompiled in the caller's scope, no longer selects the count
	// the caller confirmed. Details carry the new count.
	CodeSelectionChanged Code = "SELECTION_CHANGED"
	// CodeAICheckSettingsChanged is a 409 for the start of an AI check whose
	// estimate went by other AI settings. The estimate is made again.
	CodeAICheckSettingsChanged Code = "AI_CHECK_SETTINGS_CHANGED"
	// CodeAICheckNotAvailable is a 409 for a new AI check where the organization
	// does not use AI for triage, or has no connection for it.
	CodeAICheckNotAvailable Code = "AI_CHECK_NOT_AVAILABLE"
	// CodeHeldResultStoredNotClosed is a 409 for an accept that stored the held
	// report but could not close the item: accepting it again only closes it.
	CodeHeldResultStoredNotClosed Code = "HELD_RESULT_STORED_NOT_CLOSED"
	// CodeConfirmCriticalRequired is a 409 for retiring an import source
	// whose archive would include critical or known-exploited findings
	// without their separate confirmation (details.params.count).
	CodeConfirmCriticalRequired Code = "CONFIRM_CRITICAL_REQUIRED"
	// CodeFullDataAccessRequired is a 403 for an action on the whole
	// organization's findings by a caller whose data scope is narrowed.
	CodeFullDataAccessRequired Code = "FULL_DATA_ACCESS_REQUIRED"
	// CodeSourceNotRestorable is a 409 for using again a source that is not
	// retired any more.
	CodeSourceNotRestorable Code = "SOURCE_NOT_RESTORABLE"
	// CodeLastSSOConnection is a 409 for a change that would leave an
	// organization that requires single sign-on without a working connection.
	CodeLastSSOConnection Code = "LAST_SSO_CONNECTION"
	// CodeSSOLocked is a 409 for a change of an organization's sign-in
	// connections while a platform administrator keeps them locked.
	CodeSSOLocked Code = "SSO_LOCKED"
	// CodeSetByPlatformAdministrator is a 403 for a change of an
	// organization's sign-in by its owner while the platform administrator
	// sets sign-in up.
	CodeSetByPlatformAdministrator Code = "SET_BY_PLATFORM_ADMINISTRATOR"
	// The refusals of an organization preparing its own sign-in connection.
	CodeDraftExists         Code = "DRAFT_EXISTS"
	CodeDraftChanged        Code = "DRAFT_CHANGED"
	CodeTestNeeded          Code = "TEST_NEEDED"
	CodeClientSecretExpired Code = "CLIENT_SECRET_EXPIRED"
	CodeOtherDirectory      Code = "OTHER_DIRECTORY"
	CodeSSOChangeWaiting    Code = "SSO_CHANGE_WAITING"
	CodeTwoFactorNeeded     Code = "TWO_FACTOR_NEEDED"
	// CodeLastWayForOwners is a 409 for removing the connection without which
	// no owner could get in.
	CodeLastWayForOwners Code = "LAST_WAY_FOR_OWNERS"
	// CodeAssetGroupInUse is a 409 for deleting an asset group that scans
	// still use: deleting it would delete or empty those scans.
	CodeAssetGroupInUse Code = "ASSET_GROUP_IN_USE"
	// CodeScanProfileInUse is a 409 for deleting a scan profile that scans
	// still use: deleting it would silently detach them from it.
	CodeScanProfileInUse Code = "SCAN_PROFILE_IN_USE"
	// CodeScanWorkflowInUse is a 409 for deleting a scan workflow that scans
	// still use: those scans could not run any more.
	CodeScanWorkflowInUse Code = "SCAN_WORKFLOW_IN_USE"
	// CodeMemberEraseNotAllowed: a member's personal data cannot be erased by
	// this organization (409): the member is not offboarded, or the account is
	// not this organization's alone.
	CodeMemberEraseNotAllowed Code = "MEMBER_ERASE_NOT_ALLOWED"
	// CodeBulkTooLarge is a 400 for a bulk change by filter over its cap.
	CodeBulkTooLarge Code = "BULK_TOO_LARGE"
	// CodeTooManyIDs is a 400 for a list of ids in one request over its
	// ceiling (details.params.max, details.params.field).
	CodeTooManyIDs Code = "TOO_MANY_IDS"
	// CodeBulkNotAllowed is a 400 for a change that is never made in bulk
	// by filter (false positive, accepted risk, duplicate: they stay
	// per-finding requests with their own approval).
	CodeBulkNotAllowed Code = "BULK_NOT_ALLOWED"
	// CodeOperationRunning is a 409: the caller already has an operation
	// running.
	CodeOperationRunning Code = "OPERATION_RUNNING"
	// CodeIdempotencyKeyReused is a 422: the idempotency key was used before
	// with a different request.
	CodeIdempotencyKeyReused Code = "IDEMPOTENCY_KEY_REUSED"
	// CodeImportUnfinished is a 503 for an import that ran out of request
	// time after writing part of the file. Details hold the counts; sending
	// the same file again continues.
	CodeImportUnfinished Code = "IMPORT_UNFINISHED"
)

// Error represents a standardized API error.
type Error struct {
	// HTTP status code
	Status int `json:"-"`

	// Machine-readable error code
	Code Code `json:"code"`

	// Human-readable error message
	Message string `json:"message"`

	// Additional error details (optional)
	Details any `json:"details,omitempty"`

	// Internal error (not exposed to client)
	Err error `json:"-"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error {
	return e.Err
}

// MarshalJSON implements json.Marshaler.
func (e *Error) MarshalJSON() ([]byte, error) {
	type alias Error
	return json.Marshal(&struct {
		*alias
		Message string `json:"message"`
		Error   string `json:"error"`
	}{
		alias:   (*alias)(e),
		Message: e.publicMessage(""),
		Error:   string(e.Code),
	})
}

// Response represents the error response structure.
type Response struct {
	Error     string `json:"error"`
	Code      Code   `json:"code"`
	Message   string `json:"message"`
	Details   any    `json:"details,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// ToResponse converts the error to a response structure. The message is
// the public one (safe.go): never an id or internal error text.
func (e *Error) ToResponse() Response {
	return e.ToResponseWithRequestID("")
}

// ToResponseWithRequestID converts the error to a response with request ID.
func (e *Error) ToResponseWithRequestID(requestID string) Response {
	return Response{
		Error:     string(e.Code),
		Code:      e.Code,
		Message:   e.publicMessage(requestID),
		Details:   e.Details,
		RequestID: requestID,
	}
}

// WriteJSON writes the error as JSON to the response writer.
//
// The body carries request_id whenever the response already has an
// X-Request-ID header. The request-id middleware sets that header (validated
// or minted, never the raw client value) before any handler runs, so every
// error written through this method is correlated with no call-site change.
func (e *Error) WriteJSON(w http.ResponseWriter) {
	requestID := w.Header().Get(requestIDHeader)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(e.ToResponseWithRequestID(requestID))
}

// requestIDHeader is the response header the request-id middleware sets.
const requestIDHeader = "X-Request-ID"

// WriteJSONWithRequestID writes the error as JSON with request ID.
func (e *Error) WriteJSONWithRequestID(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-ID", requestID)
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(e.ToResponseWithRequestID(requestID))
}

// Constructor functions

// New creates a new API error.
func New(status int, code Code, message string) *Error {
	return &Error{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

// Wrap wraps an existing error with API error context.
func Wrap(err error, status int, code Code, message string) *Error {
	return &Error{
		Status:  status,
		Code:    code,
		Message: message,
		Err:     err,
	}
}

// WithDetails adds details to the error.
func (e *Error) WithDetails(details any) *Error {
	e.Details = details
	return e
}

// WithError adds an internal error.
func (e *Error) WithError(err error) *Error {
	e.Err = err
	return e
}

// Pre-defined error constructors

// BadRequest creates a 400 Bad Request error.
func BadRequest(message string) *Error {
	return New(http.StatusBadRequest, CodeBadRequest, message)
}

// Unauthorized creates a 401 Unauthorized error.
func Unauthorized(message string) *Error {
	if message == "" {
		message = "Authentication required"
	}
	return New(http.StatusUnauthorized, CodeUnauthorized, message)
}

// Forbidden creates a 403 Forbidden error.
func Forbidden(message string) *Error {
	if message == "" {
		message = "Access denied"
	}
	return New(http.StatusForbidden, CodeForbidden, message)
}

// ModuleNotEnabled creates a 403 raised by the per-tenant module gate when the
// route's module is disabled for the tenant. Carries CodeModuleNotEnabled so
// clients can distinguish it from an RBAC denial and degrade gracefully.
func ModuleNotEnabled(message string) *Error {
	if message == "" {
		message = "This module is not enabled for your team"
	}
	return New(http.StatusForbidden, CodeModuleNotEnabled, message)
}

// NotFound creates a 404 Not Found error. resource is what was not found
// ("Asset" gives "Asset not found"); a whole sentence that already says so
// ("Attachment not found", "No risk change request is waiting for this asset")
// is used as it is. About 70 callers pass the sentence, and the reply used to
// read "Attachment not found not found".
func NotFound(resource string) *Error {
	message := "Resource not found"
	if resource = strings.TrimSpace(resource); resource != "" {
		message = resource
		if !isNotFoundSentence(resource) {
			message = fmt.Sprintf("%s not found", resource)
		}
	}
	return New(http.StatusNotFound, CodeNotFound, message)
}

// isNotFoundSentence reports whether a NotFound argument is already the whole
// message rather than the name of a resource.
func isNotFoundSentence(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "not found") || strings.HasPrefix(lower, "no ")
}

// Conflict creates a 409 Conflict error.
func Conflict(message string) *Error {
	return New(http.StatusConflict, CodeConflict, message)
}

// ValidationFailed creates a 422 Unprocessable Entity error.
func ValidationFailed(message string, details any) *Error {
	return &Error{
		Status:  http.StatusUnprocessableEntity,
		Code:    CodeValidationFailed,
		Message: message,
		Details: details,
	}
}

// InternalError creates a 500 Internal Server Error.
func InternalError(err error) *Error {
	return &Error{
		Status:  http.StatusInternalServerError,
		Code:    CodeInternalError,
		Message: "An internal error occurred",
		Err:     err,
	}
}

// InternalServerError creates a 500 Internal Server Error with a message.
func InternalServerError(message string) *Error {
	if message == "" {
		message = "An internal error occurred"
	}
	return New(http.StatusInternalServerError, CodeInternalError, message)
}

// QueryTimeout returns a 503 QUERY_TIMEOUT error.
func QueryTimeout(message string) *Error {
	return New(http.StatusServiceUnavailable, CodeQueryTimeout, message)
}

// ServiceUnavailable returns a 503 SERVICE_UNAVAILABLE error.
func ServiceUnavailable(message string) *Error {
	if message == "" {
		message = "Service temporarily unavailable"
	}
	return New(http.StatusServiceUnavailable, CodeServiceUnavailable, message)
}

// RateLimitExceeded creates a 429 Too Many Requests error.
func RateLimitExceeded() *Error {
	return New(http.StatusTooManyRequests, CodeRateLimitExceeded, "Rate limit exceeded")
}

// BadGateway creates a 502 error: an upstream the request depends on failed.
func BadGateway(message string) *Error {
	return New(http.StatusBadGateway, CodeUpstreamError, message)
}

// TooManyRequests creates a 429 error with a custom message.
func TooManyRequests(message string) *Error {
	return New(http.StatusTooManyRequests, CodeRateLimitExceeded, message)
}

// Helper functions

// IsAPIError checks if an error is an API error.
func IsAPIError(err error) bool {
	_, ok := errors.AsType[*Error](err)
	return ok
}

// FromError converts any error to an API error.
func FromError(err error) *Error {
	if err == nil {
		return nil
	}

	// Already an API error
	if apiErr, ok := errors.AsType[*Error](err); ok {
		return apiErr
	}

	// Wrap unknown error as internal error
	return InternalError(err)
}

// ValidationError represents a field validation error.
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationErrors is a collection of validation errors.
type ValidationErrors []ValidationError

// Add adds a validation error.
func (v *ValidationErrors) Add(field, message string) {
	*v = append(*v, ValidationError{Field: field, Message: message})
}

// HasErrors returns true if there are validation errors.
func (v ValidationErrors) HasErrors() bool {
	return len(v) > 0
}

// ToAPIError converts validation errors to an API error.
func (v ValidationErrors) ToAPIError() *Error {
	return ValidationFailed("Validation failed", v)
}

// SafeBadRequest creates a 400 error with a safe, generic message.
// The actual error is stored internally for logging but not exposed.
// Use this instead of BadRequest(err.Error()) to prevent information leakage.
func SafeBadRequest(err error) *Error {
	return &Error{
		Status:  http.StatusBadRequest,
		Code:    CodeBadRequest,
		Message: "Invalid request",
		Err:     err,
	}
}

// SafeConflict creates a 409 error with a safe, generic message.
// Use this instead of Conflict(err.Error()) to prevent information leakage.
func SafeConflict(err error) *Error {
	return &Error{
		Status:  http.StatusConflict,
		Code:    CodeConflict,
		Message: "Resource conflict",
		Err:     err,
	}
}

// SafeForbidden creates a 403 error with a safe, generic message.
// Use this instead of Forbidden(err.Error()) to prevent information leakage.
func SafeForbidden(err error) *Error {
	return &Error{
		Status:  http.StatusForbidden,
		Code:    CodeForbidden,
		Message: "Access denied",
		Err:     err,
	}
}

// SafeUnauthorized creates a 401 error with a safe, generic message.
// Use this instead of Unauthorized(err.Error()) to prevent information leakage.
func SafeUnauthorized(err error) *Error {
	return &Error{
		Status:  http.StatusUnauthorized,
		Code:    CodeUnauthorized,
		Message: "Authentication failed",
		Err:     err,
	}
}
