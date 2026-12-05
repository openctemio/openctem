package handler

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// pathUUID reads the path parameter param as an id. A value that is not an id
// names no row: it answers 404 for resource, as an unknown or another
// organization's id does, instead of reaching SQL as text and failing there
// with a 500.
func pathUUID(w http.ResponseWriter, r *http.Request, param, resource string) (string, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, param))
	if err != nil {
		apierror.NotFound(resource).WriteJSON(w)
		return "", false
	}
	return id.String(), true
}

// cveParam reads a CVE id from the path in its catalog form: the catalogs
// and findings store "CVE-2021-44228", so "cve-2021-44228 " finds the same
// record instead of answering 404.
func cveParam(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}
