package apierror

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// FromServiceError is the one mapping from an error an application service
// returns to the API error a handler writes
// (docs/architecture/error-responses.md):
//
//	*apierror.Error                        as it is
//	shared.ErrNotFound                     404 NOT_FOUND
//	shared.ErrAlreadyExists, ErrConflict   409 CONFLICT
//	shared.ErrValidation, ErrInvalidInput  400 BAD_REQUEST
//	shared.ErrUnauthorized                 401 UNAUTHORIZED
//	shared.ErrForbidden                    403 FORBIDDEN
//	shared.ErrQueryTimeout                 503 QUERY_TIMEOUT
//	anything else                          500 INTERNAL_ERROR, generic message
//
// resource names the object of the request ("Tool"); it is the 404 message
// and the subject of a duplicate. Empty means none.
//
// A 4xx message is the sentence the service wrapped around the sentinel
// (fmt.Errorf("%w: slug is already taken", shared.ErrAlreadyExists)) or the
// Message of a shared.DomainError, whose Details are passed on. Text that
// wraps the sentinel from outside ("create group: ...") is dropped, and every
// message still passes SafeMessage. A 5xx never carries the error's text: the
// error stays on Err for the log.
func FromServiceError(err error, resource string) *Error {
	if err == nil {
		return InternalServerError("")
	}
	if apiErr, ok := errors.AsType[*Error](err); ok {
		return apiErr
	}
	resource = strings.TrimSpace(resource)

	var details any
	if de, ok := errors.AsType[*shared.DomainError](err); ok {
		details = de.Details
	}
	var e *Error
	switch {
	case errors.Is(err, shared.ErrNotFound):
		// The resource name, not the service's sentence: a 404 says the same
		// whether the row is missing or belongs to another organization.
		e = NotFound(resource)
	case errors.Is(err, shared.ErrAlreadyExists):
		msg := serviceErrorText(err, shared.ErrAlreadyExists)
		if msg == "" && resource != "" {
			msg = resource + " already exists"
		}
		e = Conflict(msg)
	case errors.Is(err, shared.ErrConflict):
		e = Conflict(serviceErrorText(err, shared.ErrConflict))
	case errors.Is(err, shared.ErrValidation):
		e = BadRequest(serviceErrorText(err, shared.ErrValidation))
	case errors.Is(err, shared.ErrInvalidInput):
		e = BadRequest(serviceErrorText(err, shared.ErrInvalidInput))
	case errors.Is(err, shared.ErrUnauthorized):
		e = Unauthorized(serviceErrorText(err, shared.ErrUnauthorized))
	case errors.Is(err, shared.ErrForbidden):
		e = Forbidden(serviceErrorText(err, shared.ErrForbidden))
	case errors.Is(err, shared.ErrQueryTimeout):
		e = FromCode(CodeQueryTimeout)
	default:
		return InternalError(err)
	}
	e.Err = err
	if details != nil {
		e.Details = details
	}
	return e
}

// WriteServiceError writes FromServiceError(err, resource) and logs a server
// failure (5xx) with the request id; a 4xx is the caller's error and is not
// logged here. log may be nil.
func WriteServiceError(w http.ResponseWriter, log *logger.Logger, err error, resource string) {
	e := FromServiceError(err, resource)
	if e.Status >= http.StatusInternalServerError {
		l := slog.Default()
		if log != nil && log.Logger != nil {
			l = log.Logger
		}
		l.Error("service error", "status", e.Status, "error", logger.SanitizeError(err),
			"request_id", logger.SanitizeValue(w.Header().Get(requestIDHeader)))
	}
	e.WriteJSON(w)
}

// serviceErrorText is the sentence a service gave with the sentinel: the
// Message of a shared.DomainError, else the text after "<sentinel>: ". It is
// "" when the error carries none, and the constructor's default applies.
func serviceErrorText(err, sentinel error) string {
	if de, ok := errors.AsType[*shared.DomainError](err); ok && de.Message != "" {
		return de.Message
	}
	msg := err.Error()
	marker := sentinel.Error() + ": "
	if i := strings.Index(msg, marker); i >= 0 {
		return strings.TrimSpace(msg[i+len(marker):])
	}
	return ""
}
