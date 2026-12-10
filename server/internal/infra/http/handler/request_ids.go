package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/apierror"
)

// Ceilings for lists of ids read from one request. Each use names the one
// that fits it, or a ceiling its own domain package already defines. The
// numbers come from what the console sends: a bulk bar sends at most the
// rows selected on one page (100 at the largest page size) or uses the
// by-filter route, and pickers send a few pages of picks. Larger sets go
// through the by-filter routes, which run as a job.
// Documented in docs/architecture/api-conventions.md ("Lists of ids").
const (
	// maxBulkRequestIDs bounds a bulk act on chosen rows (link, approve,
	// move, triage, decide).
	maxBulkRequestIDs = 500
	// maxSettingRequestIDs bounds a list that is part of a setting: zones,
	// teams, sensors, people, display order.
	maxSettingRequestIDs = 100
)

// requestIDs bounds a list of ids taken from a request, in place. It trims
// each entry, drops empty entries and duplicates (the first one wins, order
// is kept) and answers 400 TOO_MANY_IDS when the request holds more than
// limit entries; false means the response is written. An empty or missing
// list is left as is, so each caller keeps its own rule for "no ids". The ids
// are not parsed: the caller keeps its own rule for a malformed id.
func requestIDs(w http.ResponseWriter, field string, ids *[]string, limit int) bool {
	out, ok := boundIDs(w, field, *ids, limit)
	if ok {
		*ids = out
	}
	return ok
}

// requestOrderedIDs is requestIDs for a list that states an order (display
// order, reorder): a repeated id is a malformed request, not something to
// merge, so it answers 400 instead of dropping the repeat. Ids that differ
// only by surrounding space count as repeats.
func requestOrderedIDs(w http.ResponseWriter, field string, ids *[]string, limit int) bool {
	if len(*ids) > limit {
		writeTooManyIDs(w, field, limit)
		return false
	}
	seen := make(map[string]struct{}, len(*ids))
	for _, s := range *ids {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			apierror.BadRequest(field + " lists an id more than once").WriteJSON(w)
			return false
		}
		seen[s] = struct{}{}
	}
	return requestIDs(w, field, ids, limit)
}

func boundIDs(w http.ResponseWriter, field string, raw []string, limit int) ([]string, bool) {
	if len(raw) == 0 {
		return raw, true
	}
	if len(raw) > limit {
		writeTooManyIDs(w, field, limit)
		return nil, false
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, true
}

// queryIDs reads a comma-separated list of ids from a query parameter with
// the same rules as requestIDs. An absent or blank parameter gives nil.
func queryIDs(w http.ResponseWriter, r *http.Request, param string, limit int) ([]string, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(param))
	if raw == "" {
		return nil, true
	}
	return boundIDs(w, param, strings.Split(raw, ","), limit)
}

func writeTooManyIDs(w http.ResponseWriter, field string, limit int) {
	n := strconv.Itoa(limit)
	apierror.New(http.StatusBadRequest, apierror.CodeTooManyIDs,
		field+" accepts at most "+n+" ids in one request").
		WithParams(apierror.Params{"max": n, "field": field}).
		WriteJSON(w)
}
