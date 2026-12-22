package middleware

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	httpRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total number of HTTP requests",
		},
		[]string{"method", "path", "status"},
	)

	httpRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request duration in seconds",
			Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		},
		[]string{"method", "path"},
	)

	httpRequestsInFlight = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "http_requests_in_flight",
			Help: "Number of HTTP requests currently being processed",
		},
	)

	httpResponseSize = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_response_size_bytes",
			Help:    "HTTP response size in bytes",
			Buckets: []float64{100, 1000, 10000, 100000, 1000000},
		},
		[]string{"method", "path"},
	)

	// ==========================================================================
	// Security Metrics for Platform Sensors
	// ==========================================================================

	// SecurityEventsTotal counts security events by type
	SecurityEventsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "security_events_total",
			Help: "Total number of security events",
		},
		[]string{"event_type"},
	)

	// AuthFailuresTotal counts authentication failures by type
	AuthFailuresTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "auth_failures_total",
			Help: "Total number of authentication failures",
		},
		[]string{"reason"},
	)

	// BannedIPsGauge tracks currently banned IPs
	BannedIPsGauge = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "banned_ips_current",
			Help: "Current number of banned IPs due to auth failures",
		},
	)

	// PlatformJobsSubmitted counts platform jobs submitted
	PlatformJobsSubmitted = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "platform_jobs_submitted_total",
			Help: "Total number of platform jobs submitted",
		},
		[]string{"type", "status"},
	)

	// PlatformSensorsActive tracks active platform sensors
	PlatformSensorsActive = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "platform_sensors_active",
			Help: "Current number of active platform sensors",
		},
	)

	// JobValidationFailures counts job validation failures by reason
	JobValidationFailures = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "job_validation_failures_total",
			Help: "Total number of job validation failures",
		},
		[]string{"reason"},
	)
)

// RecordSecurityEvent increments the security event counter.
func RecordSecurityEvent(eventType string) {
	SecurityEventsTotal.WithLabelValues(eventType).Inc()
}

// RecordAuthFailure increments the auth failure counter.
func RecordAuthFailure(reason string) {
	AuthFailuresTotal.WithLabelValues(reason).Inc()
}

// RecordJobSubmitted increments the job submitted counter.
func RecordJobSubmitted(jobType, status string) {
	PlatformJobsSubmitted.WithLabelValues(jobType, status).Inc()
}

// RecordJobValidationFailure increments the validation failure counter.
func RecordJobValidationFailure(reason string) {
	JobValidationFailures.WithLabelValues(reason).Inc()
}

// metricsResponseWriter wraps http.ResponseWriter to capture metrics.
type metricsResponseWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int
}

func (mrw *metricsResponseWriter) WriteHeader(code int) {
	mrw.statusCode = code
	mrw.ResponseWriter.WriteHeader(code)
}

// Write implements http.ResponseWriter. Same CodeQL
// go/reflected-xss false-positive note as auditResponseWriter.Write:
// transparent passthrough, only observes bytesWritten for the
// Prometheus histogram. Dismiss as wrapper-level false-positive.
func (mrw *metricsResponseWriter) Write(b []byte) (int, error) {
	n, err := mrw.ResponseWriter.Write(b)
	mrw.bytesWritten += n
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (mrw *metricsResponseWriter) Unwrap() http.ResponseWriter { return mrw.ResponseWriter }

// Hijack implements http.Hijacker interface to support WebSocket connections.
func (mrw *metricsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := mrw.ResponseWriter.(http.Hijacker); ok {
		return hijacker.Hijack()
	}
	return nil, nil, fmt.Errorf("metricsResponseWriter: underlying ResponseWriter does not implement http.Hijacker")
}

// Metrics returns the Prometheus metrics middleware.
func Metrics() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip metrics endpoint itself
			if r.URL.Path == "/metrics" {
				next.ServeHTTP(w, r)
				return
			}

			start := time.Now()
			httpRequestsInFlight.Inc()

			mrw := &metricsResponseWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			// Deferred so a panic is counted too (as the 500 the recovery
			// middleware outside answers) and the in-flight gauge does not
			// leak one per panic. The panic continues to that middleware.
			defer func() {
				rec := recover()
				if rec != nil {
					mrw.statusCode = http.StatusInternalServerError
				}
				observeRequest(r, mrw, start)
				if rec != nil {
					panic(rec)
				}
			}()

			next.ServeHTTP(mrw, r)
		})
	}
}

// unmatchedRoute is the path label of a request no route matched.
const unmatchedRoute = "unmatched"

// routeLabel is the path label of a request: the route pattern it matched
// (/api/v1/assets/{id}), never the raw path. A raw path would put names and
// hosts from the URL into the label (tenant data, sent on to alerting) and
// let anyone mint a new series per request with random paths. Requests no
// route matched (scanners probing for files, 404s) share one label.
func routeLabel(r *http.Request) string {
	if rctx := chi.RouteContext(r.Context()); rctx != nil {
		if p := rctx.RoutePattern(); p != "" {
			return p
		}
	}
	return unmatchedRoute
}

// observeRequest records one finished request.
func observeRequest(r *http.Request, mrw *metricsResponseWriter, start time.Time) {
	duration := time.Since(start).Seconds()
	httpRequestsInFlight.Dec()

	path := routeLabel(r)

	httpRequestsTotal.WithLabelValues(
		r.Method,
		path,
		strconv.Itoa(mrw.statusCode),
	).Inc()

	httpRequestDuration.WithLabelValues(
		r.Method,
		path,
	).Observe(duration)

	httpResponseSize.WithLabelValues(
		r.Method,
		path,
	).Observe(float64(mrw.bytesWritten))
}

// normalizePath replaces dynamic path segments with placeholders.
// This prevents high cardinality in metrics labels.
func normalizePath(path string) string {
	// A secret in the path must never become a label or a span name.
	path = RedactPath(path)
	// Common patterns: UUIDs, numeric IDs
	// /api/v1/assets/123e4567-e89b-12d3-a456-426614174000 -> /api/v1/assets/{id}
	// /api/v1/users/123 -> /api/v1/users/{id}

	segments := make([]byte, 0, len(path))
	i := 0
	for i < len(path) {
		if path[i] == '/' {
			segments = append(segments, '/')
			i++
			// Check if next segment looks like an ID
			start := i
			for i < len(path) && path[i] != '/' {
				i++
			}
			segment := path[start:i]
			if isID(segment) {
				segments = append(segments, "{id}"...)
			} else {
				segments = append(segments, segment...)
			}
		} else {
			segments = append(segments, path[i])
			i++
		}
	}
	return string(segments)
}

// isID checks if a string looks like an ID (UUID or numeric).
func isID(s string) bool {
	if len(s) == 0 {
		return false
	}

	// Check for UUID pattern (36 chars with dashes)
	if len(s) == 36 {
		dashes := 0
		for _, c := range s {
			if c == '-' {
				dashes++
			} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		if dashes == 4 {
			return true
		}
	}

	// Check for numeric ID
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0 && len(s) <= 20 // Reasonable numeric ID length
}
