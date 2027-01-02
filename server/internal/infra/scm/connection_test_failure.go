package scm

import (
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// connectionTestFailure words a failed connection test. The credentials were
// refused only when the code host said so (401 or 403): a proxy or a network
// that stopped the request says nothing about them.
func connectionTestFailure(err error) (string, error) {
	var upstream *httpsec.UpstreamStatusError
	switch {
	case errors.As(err, &upstream) &&
		(upstream.Status == http.StatusUnauthorized || upstream.Status == http.StatusForbidden):
		return authenticationFailed, errors.Join(ErrAuthFailed, err)
	case errors.Is(err, ErrAuthFailed):
		return authenticationFailed, err
	}
	return connectionFailed, err
}
