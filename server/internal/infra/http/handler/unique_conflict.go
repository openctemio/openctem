package handler

import (
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// sqlStateError is the database driver's error with its SQLSTATE code; the
// handler layer reads the code without importing the driver.
type sqlStateError interface{ SQLState() string }

// uniqueViolation is SQLSTATE 23505: an insert or update that would repeat a
// value a unique constraint allows once (a second business unit of the same
// name, a duplicate key).
const uniqueViolation = "23505"

// isConflict reports an error that means "this already exists": a domain
// conflict, or a unique constraint violation anywhere in the chain.
func isConflict(err error) bool {
	if errors.Is(err, shared.ErrConflict) {
		return true
	}
	var s sqlStateError
	return errors.As(err, &s) && s.SQLState() == uniqueViolation
}

// writeUniqueConflict answers 409 for a conflict and reports whether it did.
// Every handler error mapper that can answer 500 calls it first, so a
// duplicate is the caller's mistake (409), not a server fault (500). The
// message is generic: it never names the constraint or the value.
func writeUniqueConflict(w http.ResponseWriter, err error) bool {
	if !isConflict(err) {
		return false
	}
	apierror.SafeConflict(err).WriteJSON(w)
	return true
}
