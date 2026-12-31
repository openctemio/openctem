package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// clientErrorMaxBody bounds a client error report. The report is a few
// short fields; anything longer is not a report.
const clientErrorMaxBody = 1024

// clientErrorKind maps a reported kind to one of the fixed kinds; anything
// else is "other". It returns a constant, never the caller's string, so the
// label set is fixed and nothing the caller sent reaches the log.
func clientErrorKind(reported string) string {
	switch reported {
	case "chunk_load":
		return "chunk_load"
	case "render":
		return "render"
	case "unhandled":
		return "unhandled"
	default:
		return "other"
	}
}

// clientErrorClass maps a reported error class to one of the fixed class
// names; anything else is "other". Like the kind, it returns a constant.
func clientErrorClass(reported string) string {
	switch reported {
	case "Error", "TypeError", "ReferenceError", "SyntaxError", "RangeError",
		"ChunkLoadError", "NetworkError":
		return reported
	case "":
		return clientReportNone
	default:
		return "other"
	}
}

// Where the console caught an error.
const (
	clientOriginPage    = "page"
	clientOriginApp     = "app"
	clientOriginEvent   = "event"
	clientOriginPromise = "promise"
)

// clientErrorOrigin keeps where the console caught the error when it is one
// of the fixed values; anything else is "other".
func clientErrorOrigin(reported string) string {
	switch reported {
	case clientOriginPage, clientOriginApp, clientOriginEvent, clientOriginPromise:
		return reported
	case "":
		return clientReportNone
	default:
		return "other"
	}
}

// clientPlaceOutside is the place of an error thrown by a script that is
// not the console's (a browser extension, another site).
const clientPlaceOutside = "outside"

// clientErrorPlace returns the reported place when it is "outside" or has
// the shape of one of the console's script files with a line and a column,
// "none" when it is absent, else "unknown". An address, a query or a path
// has characters the shape does not allow.
func clientErrorPlace(reported string) string {
	switch reported {
	case clientPlaceOutside:
		return clientPlaceOutside
	case "":
		return clientReportNone
	}
	if len(reported) > clientPlaceMaxLen || !clientErrorPlacePattern.MatchString(reported) {
		return clientReportUnknown
	}
	return reported
}

// The value logged for a field the report left out (a page built before
// the field), and for one that does not have the field's shape.
const (
	clientReportNone    = "none"
	clientReportUnknown = "unknown"
)

// clientPlaceMaxLen is the longest place: an 80 character name, ".js", and
// a line and a column of seven digits.
const clientPlaceMaxLen = 99

// Limits of a reported route pattern. The deepest console route has five
// segments and the longest is far below the length.
const (
	clientRouteMaxLen      = 160
	clientRouteMaxSegments = 10
)

var (
	// A static segment of a console route: lower-case letters and hyphens.
	// No digits, so an id, a number or a token cannot pass as one.
	clientRouteStatic = regexp.MustCompile(`^[a-z][a-z-]{0,39}$`)
	// A dynamic segment, as written in the route tree: [id], [...slug].
	clientRouteParam = regexp.MustCompile(`^\[(\.\.\.)?[a-z][a-z_]{0,30}\]$`)
	// A build version: v1.2.3 with an optional pre-release and build part
	// (v0.33.0, v0.33.0-dev+0a1b2c3d), or "dev".
	clientBuildVersion = regexp.MustCompile(`^(dev|v?\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.-]{1,40})?(\+[0-9A-Za-z.-]{1,40})?)$`)
	// A script file of the console with a line and a column:
	// 0a1b2c3d.js:1:2345. Mirrors PLACE in web/src/lib/client-errors.ts.
	clientErrorPlacePattern = regexp.MustCompile(`^[0-9A-Za-z_.~-]{1,80}\.js:\d{1,7}:\d{1,7}$`)
)

// clientRoutePattern returns the reported route pattern (the console's route
// template such as /findings/[id]) when it has the shape of one, else
// "unknown". A concrete address cannot pass: its ids, numbers and tokens are
// not lower-case words, and a query or fragment is refused, so no
// organization's data reaches the log. An absent route is "none" (a page
// built before the field).
func clientRoutePattern(reported string) string {
	switch reported {
	case "/":
		return reported
	case "":
		return clientReportNone
	}
	if len(reported) > clientRouteMaxLen || !strings.HasPrefix(reported, "/") {
		return clientReportUnknown
	}
	segs := strings.Split(reported[1:], "/")
	if len(segs) > clientRouteMaxSegments {
		return clientReportUnknown
	}
	for _, s := range segs {
		if !clientRouteStatic.MatchString(s) && !clientRouteParam.MatchString(s) {
			return clientReportUnknown
		}
	}
	return reported
}

// clientWebVersion returns the reported web build version when it has the
// shape of one, "none" when it is absent (a page built before the field),
// else "unknown".
func clientWebVersion(reported string) string {
	if reported == "" {
		return clientReportNone
	}
	if len(reported) > 64 || !clientBuildVersion.MatchString(reported) {
		return clientReportUnknown
	}
	return reported
}

// ClientErrorReport is what the web console sends when it hits an error.
// No message, stack, address, query or user detail is accepted, so a report
// can carry no personal or organization data to the operator's log and
// alerts: only fixed values, the route template of the page and a place in
// the console's own scripts.
type ClientErrorReport struct {
	// Kind: chunk_load (a code chunk failed to load, typical after a
	// deploy), render (an error boundary caught a render error),
	// unhandled (an uncaught error or rejection), other.
	Kind string `json:"kind" example:"chunk_load" enums:"chunk_load,render,unhandled,other"`
	// ErrorClass is the class of the error; any other value is kept as
	// "other". NetworkError is a request that could not reach the server.
	ErrorClass string `json:"error_class,omitempty" example:"TypeError" enums:"Error,TypeError,ReferenceError,SyntaxError,RangeError,ChunkLoadError,NetworkError,other"`
	// Route is the route template of the page (/findings/[id]), never its
	// address: lower-case words and [param] segments only, at most 160
	// characters. Anything else is kept as "unknown".
	Route string `json:"route,omitempty" example:"/findings/[id]" maxLength:"160"`
	// WebVersion is the web build version (v0.33.0, or dev). Anything else
	// is kept as "unknown".
	WebVersion string `json:"web_version,omitempty" example:"v0.33.0" maxLength:"64"`
	// Origin is where the console caught the error: page (a section's error
	// boundary, the shell stayed up), app (the root boundary, the whole app
	// was replaced), event (an uncaught error), promise (an unhandled
	// rejection). Any other value is kept as "other".
	Origin string `json:"origin,omitempty" example:"app" enums:"page,app,event,promise"`
	// Place is where the error was thrown: the file name, line and column
	// when it was one of the console's own scripts (0a1b2c3d.js:1:2345),
	// or outside (a browser extension, another site's script), of which
	// nothing is named. Anything else is kept as "unknown".
	Place string `json:"place,omitempty" example:"0a1b2c3d.js:1:2345" maxLength:"99"`
}

// ClientErrorHandler counts errors browsers report, for the operator's
// web error alert (docs/operations/monitoring.md, WebClientErrors).
type ClientErrorHandler struct {
	logger *logger.Logger
}

// NewClientErrorHandler creates the handler.
func NewClientErrorHandler(log *logger.Logger) *ClientErrorHandler {
	return &ClientErrorHandler{logger: log}
}

// Report counts one client error.
// @Summary      Report a web client error
// @Description  Counts an error the web console hit, by kind, for operator alerting. Public (errors happen before sign-in too), rate limited per client address and overall, body at most 1 KiB. Only fixed values are kept: the kind (the metric label), the error class, the route template of the page (never its address), the web build version, where the error was caught and the console script file, line and column it was thrown at (all but the kind are logged, not labels).
// @Tags         Health
// @Accept       json
// @Param        body  body  ClientErrorReport  true  "The error kind, class, route template, web version, origin and place"
// @Success      204
// @Failure      400  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /client-errors [post]
func (h *ClientErrorHandler) Report(w http.ResponseWriter, r *http.Request) {
	var req ClientErrorReport
	if err := json.NewDecoder(io.LimitReader(r.Body, clientErrorMaxBody)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid report").WriteJSON(w)
		return
	}
	kind := clientErrorKind(req.Kind)
	// Only the kind is a metric label (a fixed set); the route and version
	// sets grow with the console, so they go to the log only.
	metrics.WebClientErrorsTotal.WithLabelValues(kind).Inc()
	h.logger.Warn("web client error reported", "kind", kind,
		"error_class", clientErrorClass(req.ErrorClass),
		"route", clientRoutePattern(req.Route),
		"web_version", clientWebVersion(req.WebVersion),
		"origin", clientErrorOrigin(req.Origin),
		"place", clientErrorPlace(req.Place))
	w.WriteHeader(http.StatusNoContent)
}
