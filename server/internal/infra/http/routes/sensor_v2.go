package routes

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// Sensor self-renewal budget, per sensor: a burst of 5, then one every 2 minutes.
const (
	renewRatePerSecond = 1.0 / 120.0
	renewBurst         = 5
)

// Per-sensor budgets of the v2 results routes, on top of the per-tenant
// ingest rate. Writes: 10/s, burst 20 (a segmented report sends at most 4
// segments in flight). Reads (status polls every Retry-After: 2 s, hello):
// 5/s, burst 20. Variables so a test can lift them.
var (
	v2WriteRatePerSensor  = 10.0
	v2WriteBurstPerSensor = 20
	v2ReadRatePerSensor   = 5.0
	v2ReadBurstPerSensor  = 20
	// The control plane (heartbeats, polls, claims, transitions, logs,
	// manifests, fingerprint queries) per tenant, on top of the per-sensor
	// budgets: an organization with many sensors cannot multiply the
	// per-sensor budget without bound. Sized for large fleets (1000 sensors
	// heartbeating every 30 s and polling every 5 s stay well inside).
	v2ControlRatePerTenant  = 500.0
	v2ControlBurstPerTenant = 1000
	// Content reads (the desired list, a pack's index and its files) have a
	// budget of their own, per sensor and per tenant: an update of a pack
	// asks for one file per request, so on the read budget a large update is
	// refused half way and takes the polls for jobs down with it.
	v2ContentRatePerSensor  = 50.0
	v2ContentBurstPerSensor = 300
	v2ContentRatePerTenant  = 500.0
	v2ContentBurstPerTenant = 1000
	// Whole packs, per sensor: one request carries a whole pack, so the
	// budget is small. Per tenant they count with the other content reads.
	v2PackRatePerSensor  = 5.0
	v2PackBurstPerSensor = 20
)

// sensorV2Budgets are the rate and concurrency budgets of the sensor
// routes. One set serves both protocol v2 and protocol v3 (which runs every
// call through the same routes, RFC-059), so a sensor cannot double its
// budget by using both.
type sensorV2Budgets struct {
	// tenant is the per-tenant ingest budget shared with v1 (nil when rate
	// limiting is off).
	tenant      *middleware.TelemetryRateLimiter
	write       *middleware.TelemetryRateLimiter
	read        *middleware.TelemetryRateLimiter
	renew       *middleware.TelemetryRateLimiter
	concurrency *middleware.TenantConcurrencyLimiter
	// perSensor and sharedPool bound the result uploads in flight per
	// sensor, and of all shared sensors together (research/191 R-1).
	perSensor  *middleware.TenantConcurrencyLimiter
	sharedPool *middleware.TenantConcurrencyLimiter
	// control is the per-tenant control-plane budget.
	control *middleware.TelemetryRateLimiter
	// contentTenant, content and pack are the budgets of the content reads.
	contentTenant *middleware.TelemetryRateLimiter
	content       *middleware.TelemetryRateLimiter
	pack          *middleware.TelemetryRateLimiter
}

func newSensorV2Budgets(tenantRateLimiter *middleware.TelemetryRateLimiter, log *logger.Logger) *sensorV2Budgets {
	return &sensorV2Budgets{
		tenant:      tenantRateLimiter,
		write:       middleware.NewTelemetryRateLimiter(v2WriteRatePerSensor, v2WriteBurstPerSensor, 10*time.Minute, log),
		read:        middleware.NewTelemetryRateLimiter(v2ReadRatePerSensor, v2ReadBurstPerSensor, 10*time.Minute, log),
		renew:       middleware.NewTelemetryRateLimiter(renewRatePerSecond, renewBurst, time.Hour, log),
		concurrency: middleware.NewTenantConcurrencyLimiter(IngestMaxConcurrentPerTenant),
		perSensor:   middleware.NewTenantConcurrencyLimiter(IngestMaxConcurrentPerSensor),
		sharedPool:  middleware.NewTenantConcurrencyLimiter(IngestMaxConcurrentPerTenant),
		control:     middleware.NewTelemetryRateLimiter(v2ControlRatePerTenant, v2ControlBurstPerTenant, 10*time.Minute, log),

		contentTenant: middleware.NewTelemetryRateLimiter(v2ContentRatePerTenant, v2ContentBurstPerTenant, 10*time.Minute, log),
		content:       middleware.NewTelemetryRateLimiter(v2ContentRatePerSensor, v2ContentBurstPerSensor, 10*time.Minute, log),
		pack:          middleware.NewTelemetryRateLimiter(v2PackRatePerSensor, v2PackBurstPerSensor, 10*time.Minute, log),
	}
}

// registerSensorV2Routes mounts sensor protocol v2 results (RFC-026,
// docs/rfcs/RFC-026-sensor-results-ingest.md) under /api/v2/sensor.
//
// Only the sensor authenticator runs on this group (RFC-023 C-2): user JWTs,
// session cookies and oct_ API keys are refused, as sensor keys are refused
// on every user route. Every write goes through the v2 edge chain, which
// rate-limits, checks the headers, verifies Content-Digest and decodes with a
// bound before the handler sees a byte (middleware/ingest_v2.go).
//
// The control plane of RFC-029 (heartbeat, commands, suppressions,
// fingerprint queries, key renewal) is mounted in the same group when ctl is
// not nil; its handlers call the services protocol v1 uses.
//
// tenantRateLimiter is the per-tenant ingest budget shared with v1 (nil when
// rate limiting is off).
func registerSensorV2Routes(router Router, h *handler.SensorResultsV2Handler, ctl *handler.SensorControlV2Handler,
	tenantRateLimiter *middleware.TelemetryRateLimiter, log *logger.Logger,
) {
	mountSensorV2(router, h, ctl, newSensorV2Budgets(tenantRateLimiter, log), h.Authenticate)
}

// sensorV2InProcess is the v2 route group protocol v3 serves its calls
// through (RFC-059 T2): the same routes, edge chain and budgets, behind
// handler.AuthenticateInProcess, which only accepts an identity the v3
// server put in the context. It is never mounted on a listener.
func sensorV2InProcess(h *handler.SensorResultsV2Handler, ctl *handler.SensorControlV2Handler, b *sensorV2Budgets) http.Handler {
	r := infrahttp.NewChiRouter()
	mountSensorV2(r, h, ctl, b, h.AuthenticateInProcessWithPolicies)
	return r.Handler()
}

// mountSensorV2 mounts the v2 routes on router behind the route metrics and
// authenticate (h.Authenticate on the listener, handler.AuthenticateInProcess
// for protocol v3, whose calls are counted per v2 route too).
//
//nolint:cyclop // route registration
func mountSensorV2(router Router, h *handler.SensorResultsV2Handler, ctl *handler.SensorControlV2Handler,
	b *sensorV2Budgets, authenticate Middleware,
) {
	limits := h.Limits()
	throttleWrite := middleware.V2Throttle(b.tenant, b.write, b.concurrency, handler.SensorKey)
	throttleRead := middleware.V2Throttle(nil, b.read, nil, handler.SensorKey)
	// The content chain of a PUT, in the RFC-026 §3.3 order. BodyLimit
	// replaces the global 10 MB limit with the v2 request limit.
	// One sensor (or the shared sensors together) cannot take every
	// in-flight slot of its organization (or, having none, go unbounded).
	inFlight := middleware.V2SensorInFlight(b.perSensor, b.sharedPool, sensorInFlightKey)
	content := []Middleware{
		throttleWrite,
		inFlight,
		middleware.V2ContentType(),
		middleware.V2ContentEncoding(),
		middleware.BodyLimit(limits.MaxContentBytes),
		middleware.V2ReadVerified(limits),
	}
	commit := []Middleware{throttleWrite, inFlight, middleware.BodyLimit(1 << 20)}

	// Control plane (RFC-029): per-sensor budgets only (the per-tenant ingest
	// budget is for report writes). Key renewal also takes a per-sensor renewal
	// budget (a burst of 5, then one every 2 minutes): it mints a credential each
	// time, and a stolen key must not mint an unbounded set of fresh ones.
	controlWrite := []Middleware{middleware.V2Throttle(b.control, b.write, nil, handler.SensorKey)}
	controlRead := []Middleware{middleware.V2Throttle(b.control, b.read, nil, handler.SensorKey)}
	keys := []Middleware{middleware.V2Throttle(nil, b.renew, nil, handler.SensorKey), controlWrite[0]}
	if ctl != nil {
		h.SetControlFeatures(ctl.Features())
	}

	router.Group(protov2.PathPrefix, func(r Router) {
		r.GET("/hello", h.Hello, throttleRead)

		r.PUT("/results/{report_id}", h.PutReport, content...)
		r.PUT("/results/{report_id}/segments/{seq}", h.PutSegment, content...)
		r.POST("/results/{report_id}/commit", h.Commit, commit...)
		r.GET("/results/{report_id}", h.Status, throttleRead)
		r.DELETE("/results/{report_id}", h.Abandon, throttleRead)

		r.PUT("/commands/{command_id}/results/{report_id}", h.PutReport, content...)
		r.PUT("/commands/{command_id}/results/{report_id}/segments/{seq}", h.PutSegment, content...)
		r.POST("/commands/{command_id}/results/{report_id}/commit", h.Commit, commit...)

		if ctl == nil {
			return
		}
		if ctl.HasIngest() {
			r.POST(protov2.HeartbeatPath, ctl.Heartbeat, controlWrite...)
			r.POST(protov2.FingerprintsCheckPath, ctl.CheckFingerprints, controlWrite...)
			r.POST(protov2.BaselineDiffPath, ctl.BaselineDiff, controlWrite...)
			r.POST(protov2.KeysPath, ctl.RenewKey, keys...)
			// Self-binding a signing key (RFC-052 §4.8) mints a credential
			// like renewal: the same per-sensor budget.
			r.POST(protov2.IdentityBindPath, ctl.BindKey, keys...)
			r.PUT(protov2.ManifestPath, ctl.PutManifest, controlWrite...)
			r.GET(protov2.ManifestPath, ctl.GetManifest, controlRead...)
			r.PUT(protov2.ConfigReportPath, ctl.PutConfigReport, controlWrite...)
		}
		if ctl.HasCommands() {
			r.GET(protov2.CommandsPath, ctl.PollCommands, controlRead...)
			r.POST("/commands/{command_id}/claim", ctl.ClaimCommand, controlWrite...)
			r.POST("/commands/{command_id}/start", ctl.StartCommand, controlWrite...)
			r.POST("/commands/{command_id}/complete", ctl.CompleteCommand, controlWrite...)
			r.POST("/commands/{command_id}/fail", ctl.FailCommand, controlWrite...)
			r.POST("/commands/{command_id}/release", ctl.ReleaseCommand, controlWrite...)
		}
		if ctl.HasEgress() {
			// Proxy pools (docs/architecture/sensor-proxies.md): the leasing
			// sensor's health report of its job's pool.
			r.POST("/commands/{command_id}/"+protov2.EgressReportAction, ctl.EgressReport, controlWrite...)
		}
		if ctl.HasTaskSecrets() {
			// Task secrets (docs/architecture/task-secrets.md): the sealed
			// values of a claimed job's secret refs, for one task.
			r.POST("/commands/{command_id}/"+protov2.SecretsAction, ctl.TaskSecrets, controlWrite...)
		}
		if ctl.HasLogs() {
			// Per-task logs (RFC-029 §4.4.1): the control write budget, a
			// 256 KiB body (decoded with that bound by the handler).
			r.POST("/commands/{command_id}/logs", ctl.CommandLogs, controlWrite...)
		}
		if ctl.HasSuppressions() {
			r.GET(protov2.SuppressionsPath, ctl.Suppressions, controlRead...)
		}
		if c := ctl.Content(); c != nil {
			// Content delivery (docs/architecture/content-packs.md): budgets
			// of its own, so an update never costs the sensor its polls.
			contentRead := middleware.V2Throttle(b.contentTenant, b.content, nil, handler.SensorKey)
			packRead := middleware.V2Throttle(b.contentTenant, b.pack, nil, handler.SensorKey)
			r.GET(protov2.ContentPath+"/desired", c.Desired, contentRead)
			r.GET(protov2.ContentPath+"/packs/{digest}", c.Pack, packRead)
			r.GET(protov2.ContentPath+"/packs/{digest}/index", c.Index, contentRead)
			r.GET(protov2.ContentPath+"/packs/{digest}/files/{sha256}", c.File, contentRead)
		}
		if f := ctl.FeedRelay(); f != nil {
			// Feed relay (RFC-142): only the designated platform relay sensor
			// is served. A file upload replaces the global body limit with
			// the relay's per-file cap and is streamed to the spool.
			r.GET("/feed-relay-rounds/next", f.Next, controlRead...)
			r.PUT("/feed-relay-rounds/{round_id}/files/{name}", f.Upload, controlWrite[0], middleware.BodyLimit(handler.FeedRelayUploadLimit))
			r.POST("/feed-relay-rounds/{round_id}/done", f.Done, controlWrite[0], middleware.BodyLimit(1<<20))
		}
		if e := ctl.EdgeSync(); e != nil {
			// Edge sync (RFC-159): the relay sensor uploads the sealed
			// objects of its own open edge_sync job, one per request.
			r.PUT("/commands/{command_id}/sync-objects/{kind}/{seq}", e.Upload, controlWrite[0], middleware.BodyLimit(handler.EdgeSyncUploadLimit))
		}
		if l := ctl.LookupJobs(); l != nil {
			// Lookup jobs (lookup.ct@1): only a platform (instance-scope)
			// sensor reporting the capability is served.
			r.GET("/lookups/next", l.Next, controlRead...)
			r.POST("/lookups/{job_id}/done", l.Done, controlWrite[0], middleware.BodyLimit(handler.LookupJobResultLimit))
		}
	}, middleware.V2Observe(v2RouteName), authenticate)
}

// v2RouteNames maps the matched route pattern to the metric label.
var v2RouteNames = map[string]string{
	protov2.PathPrefix + "/hello":                                                    "hello",
	protov2.PathPrefix + "/results/{report_id}":                                      "report",
	protov2.PathPrefix + "/results/{report_id}/segments/{seq}":                       "segment",
	protov2.PathPrefix + "/results/{report_id}/commit":                               "commit",
	protov2.PathPrefix + "/commands/{command_id}/results/{report_id}":                "report",
	protov2.PathPrefix + "/commands/{command_id}/results/{report_id}/segments/{seq}": "segment",
	protov2.PathPrefix + "/commands/{command_id}/results/{report_id}/commit":         "commit",

	protov2.PathPrefix + protov2.HeartbeatPath:                                  "heartbeat",
	protov2.PathPrefix + protov2.CommandsPath:                                   "commands",
	protov2.PathPrefix + "/commands/{command_id}/claim":                         "claim",
	protov2.PathPrefix + "/commands/{command_id}/start":                         "start",
	protov2.PathPrefix + "/commands/{command_id}/complete":                      "complete",
	protov2.PathPrefix + "/commands/{command_id}/fail":                          "fail",
	protov2.PathPrefix + "/commands/{command_id}/logs":                          "logs",
	protov2.PathPrefix + "/commands/{command_id}/egress-report":                 "egress_report",
	protov2.PathPrefix + "/commands/{command_id}/secrets":                       "secrets",
	protov2.PathPrefix + protov2.SuppressionsPath:                               "suppressions",
	protov2.PathPrefix + protov2.ContentPath + "/desired":                       "content_desired",
	protov2.PathPrefix + protov2.ContentPath + "/packs/{digest}":                "content_pack",
	protov2.PathPrefix + protov2.ContentPath + "/packs/{digest}/index":          "content_index",
	protov2.PathPrefix + protov2.ContentPath + "/packs/{digest}/files/{sha256}": "content_file",
	protov2.PathPrefix + protov2.FingerprintsCheckPath:                          "fingerprints_check",
	protov2.PathPrefix + protov2.BaselineDiffPath:                               "baseline_diff",
	protov2.PathPrefix + protov2.KeysPath:                                       "keys",
	protov2.PathPrefix + protov2.ManifestPath:                                   "manifest",
	protov2.PathPrefix + protov2.ConfigReportPath:                               "config_report",
}

// v2RouteName is the closed-set route label of a v2 request ("other" for no
// match). Read after the request was routed, when chi knows the pattern.
func v2RouteName(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if name, ok := v2RouteNames[rc.RoutePattern()]; ok {
			return name
		}
	}
	return "other"
}

// sensorControlV2Handler builds the RFC-029 control-plane handler from the
// protocol v1 handlers, so both protocols share every service. Nil when
// neither the ingest nor the command handler is wired.
func sensorControlV2Handler(h Handlers, log *logger.Logger) *handler.SensorControlV2Handler {
	if h.Ingest == nil && h.Command == nil {
		return nil
	}
	ctl := handler.NewSensorControlV2Handler(h.Ingest, h.Command, h.Suppression, log)
	if h.ProxyPool != nil {
		ctl.SetEgress(h.ProxyPool.Service())
	}
	if h.TaskSecrets != nil {
		ctl.SetTaskSecrets(h.TaskSecrets)
	}
	return ctl
}

// sensorInFlightKey is the authenticated sensor's in-flight key and whether
// it is a shared sensor ("" when there is none).
func sensorInFlightKey(r *http.Request) (string, bool) {
	s := handler.SensorFromContext(r.Context())
	if s == nil {
		return "", false
	}
	return s.ID.String(), s.IsShared()
}
