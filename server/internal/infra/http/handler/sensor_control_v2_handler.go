package handler

// Sensor protocol v2 control plane (RFC-029,
// docs/rfcs/RFC-029-sensor-protocol-v2-and-sdk-stability.md): heartbeat,
// commands, suppressions, fingerprint queries and key renewal under
// /api/v2/sensor. Each handler calls the same application service as its
// protocol v1 counterpart; only the wire differs. Identity is the sensor key
// (the v2 authenticator put the sensor in the context); no request header or
// body field can name another sensor or tenant.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	proxypoolapp "github.com/openctemio/openctem/server/internal/app/proxypool"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// SensorControlV2Handler serves the v2 control-plane routes. Any of its
// collaborators may be nil; Features lists only what is wired.
type SensorControlV2Handler struct {
	ingest       *IngestHandler
	commands     *CommandHandler
	suppressions *SuppressionHandler
	content      *SensorContentV2Handler
	feedRelay    *FeedRelayHandler
	edgeSync     *EdgeSyncUploadHandler
	lookupJobs   *LookupJobHandler
	egress       *proxypoolapp.Service
	secrets      TaskSecrets
	limits       protov2.Limits
	logger       *logger.Logger
}

// NewSensorControlV2Handler builds the handler.
func NewSensorControlV2Handler(ih *IngestHandler, ch *CommandHandler, sh *SuppressionHandler,
	log *logger.Logger,
) *SensorControlV2Handler {
	return &SensorControlV2Handler{
		ingest: ih, commands: ch, suppressions: sh,
		limits: protov2.DefaultLimits(), logger: log.With("handler", "sensor-control-v2"),
	}
}

// Features are the RFC-029 features this handler can serve, in hello order.
func (h *SensorControlV2Handler) Features() []string {
	var out []string
	if h.ingest != nil {
		out = append(out, protov2.FeatureHeartbeat)
	}
	if h.commands != nil {
		out = append(out, protov2.FeatureCommands)
	}
	if h.suppressions != nil {
		out = append(out, protov2.FeatureSuppressions)
	}
	if h.ingest != nil {
		out = append(out, protov2.FeatureFingerprints, protov2.FeatureKeys, protov2.FeatureLoad)
	}
	if h.commands != nil {
		out = append(out, protov2.FeatureRelease)
	}
	if h.ingest != nil && h.ingest.sensorService.SupportsManifests() {
		out = append(out, protov2.FeatureManifest)
	}
	if h.ingest != nil {
		out = append(out, protov2.FeatureLocalPolicy, protov2.FeatureCommandProgress, protov2.FeatureLocalStore)
	}
	if h.ingest != nil && h.ingest.sensorService.SupportsManifests() {
		out = append(out, protov2.FeaturePosture)
	}
	if h.commands != nil {
		out = append(out, protov2.FeatureCapacity, protov2.FeatureRefusal, protov2.FeatureFailureClass)
	}
	if h.ingest != nil && h.ingest.sensorService.SupportsConfigReports() {
		out = append(out, protov2.FeatureConfigReport)
	}
	if h.HasLogs() {
		out = append(out, protov2.FeatureLogs)
	}
	if h.commands != nil && h.commands.service.SignsJobs() {
		out = append(out, protov2.FeatureSignedJobs)
	}
	if h.ingest != nil && h.ingest.sensorService.SupportsKeyBind() {
		out = append(out, protov2.FeatureKeyBind)
	}
	return out
}

// HasLogs reports whether the logs resource is served.
func (h *SensorControlV2Handler) HasLogs() bool { return h.commands != nil && h.commands.logs != nil }

// HasIngest, HasCommands and HasSuppressions tell route registration which
// routes to mount.
func (h *SensorControlV2Handler) HasIngest() bool { return h.ingest != nil }

// HasCommands reports whether the command routes are served.
func (h *SensorControlV2Handler) HasCommands() bool { return h.commands != nil }

// SetContent serves the content delivery routes with c (nil: none).
func (h *SensorControlV2Handler) SetContent(c *SensorContentV2Handler) { h.content = c }

// Content is the content delivery handler, nil when not served.
func (h *SensorControlV2Handler) Content() *SensorContentV2Handler { return h.content }

// SetFeedRelay serves the feed relay routes (RFC-142) on this control plane.
func (h *SensorControlV2Handler) SetFeedRelay(f *FeedRelayHandler) { h.feedRelay = f }

// FeedRelay is the feed relay handler (nil: not served).
func (h *SensorControlV2Handler) FeedRelay() *FeedRelayHandler { return h.feedRelay }

// SetEdgeSync serves the edge sync object uploads on this control plane.
func (h *SensorControlV2Handler) SetEdgeSync(e *EdgeSyncUploadHandler) { h.edgeSync = e }

// EdgeSync is the edge sync upload handler (nil: not served).
func (h *SensorControlV2Handler) EdgeSync() *EdgeSyncUploadHandler { return h.edgeSync }

// SetLookupJobs serves the lookup job routes on this control plane.
func (h *SensorControlV2Handler) SetLookupJobs(l *LookupJobHandler) { h.lookupJobs = l }

// LookupJobs returns the lookup job routes (nil: not served).
func (h *SensorControlV2Handler) LookupJobs() *LookupJobHandler { return h.lookupJobs }

// HasSuppressions reports whether the suppressions route is served.
func (h *SensorControlV2Handler) HasSuppressions() bool { return h.suppressions != nil }

// sensorForV2 returns the authenticated tenant sensor, or writes 401 / 403
// scope-denied (a shared sensor, which has no tenant, RFC-026 §10.1) and
// returns nil.
func sensorForV2(w http.ResponseWriter, r *http.Request) *sensor.Sensor {
	s := SensorFromContext(r.Context())
	if s == nil {
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
		return nil
	}
	if s.TenantID == nil || s.IsShared() {
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return nil
	}
	return s
}

// controlSensorForV2 returns the authenticated sensor for the routes a
// shared sensor uses too (heartbeat, command claim and transitions, logs):
// an organization sensor with its tenant, or a shared sensor (scope
// instance, no tenant). Anything else writes 401 / 403 and returns nil.
func controlSensorForV2(w http.ResponseWriter, r *http.Request) *sensor.Sensor {
	s := SensorFromContext(r.Context())
	if s == nil {
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
		return nil
	}
	if s.IsShared() != (s.TenantID == nil) {
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return nil
	}
	return s
}

// namesAnotherSensor reports whether the body of a shared sensor's manifest
// or config report carries a top-level sensor_id that is not its own. The
// row written is always the authenticated sensor's; a body that says
// otherwise is refused rather than stored under this sensor. A body that is
// not a JSON object is left to the parser.
func namesAnotherSensor(s *sensor.Sensor, raw []byte) bool {
	if !s.IsShared() {
		return false
	}
	var body struct {
		SensorID json.RawMessage `json:"sensor_id"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.SensorID == nil {
		return false
	}
	var id string
	return json.Unmarshal(body.SensorID, &id) != nil || id != s.ID.String()
}

// commandTenant is the tenant a command route of sensor s runs in: an
// organization sensor's own tenant, or, for a shared sensor, the tenant of
// the shared job commandID it holds (read from the command; nothing the
// sensor sends names it). A shared sensor that does not hold the command
// gets 404 command-not-found, and ok is false.
func (h *SensorControlV2Handler) commandTenant(w http.ResponseWriter, r *http.Request, s *sensor.Sensor, commandID string) (string, bool) {
	if !s.IsShared() {
		return s.TenantID.String(), true
	}
	cmd, err := h.commands.service.HeldSharedJob(r.Context(), s, commandID)
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			h.internal(w, "shared_job", err)
			return "", false
		}
		protov2.NewProblem(protov2.ProblemCommandNotFound).Write(w)
		return "", false
	}
	return cmd.TenantID.String(), true
}

// decodeControl reads a control-plane JSON body of at most maxBytes into v.
// An empty body leaves v at its zero value. Decoding is lenient: unknown
// members are ignored (RFC-029 D4). It writes the problem and returns false
// on a refused body.
func decodeControl(w http.ResponseWriter, r *http.Request, maxBytes int64, v any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return false
	}
	if int64(len(raw)) > maxBytes {
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(maxBytes).Write(w)
		return false
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return true
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || mt != protov2.MediaTypeJSON {
			protov2.NewProblem(protov2.ProblemUnsupportedMediaType).WithAccept(protov2.MediaTypeJSON).Write(w)
			return false
		}
	}
	if err := json.Unmarshal(raw, v); err != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return false
	}
	return true
}

func writeV2JSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", protov2.MediaTypeJSON)
	w.Header().Set(protov2.HeaderProtocol, strconv.Itoa(protov2.ProtocolVersion))
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *SensorControlV2Handler) internal(w http.ResponseWriter, route string, err error) {
	h.logger.Error("v2 sensor request failed", "route", route, "error", sanitizeLogField(err.Error()))
	protov2.NewProblem(protov2.ProblemInternal).Write(w)
}

// =============================================================================
// Heartbeat
// =============================================================================

// Heartbeat handles POST /api/v2/sensor/heartbeat (RFC-029 §4.3). The body is
// the v1 heartbeat body; the doorbell is always on. A disabled sensor reaches
// here only on this route (the v2 authenticator lets it through as paused)
// and is told to pause; nothing is written for it.
func (h *SensorControlV2Handler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	var req HeartbeatRequest
	if !decodeControl(w, r, h.limits.MaxControlBodyBytes, &req) {
		return
	}
	start := time.Now()
	defer func() { h.ingest.observeHeartbeat(time.Since(start)) }()
	id := sensorIdentityFromContext(r.Context())
	// The doorbell rings first so the write stores the deadline of the
	// interval just advised (RFC-035 §5.6); a v2 sensor always follows it.
	var hints sensor.HeartbeatHints
	if h.ingest.doorbell != nil {
		protocol, binding, _ := heartbeatTransport(r.Context(), &req)
		hints = h.ingest.doorbell.Ring(r.Context(), sensorapp.DoorbellRequest{
			Identity: id, Aware: true,
			NoFreeSlots: req.Capacity != nil && req.Capacity.SlotsTotal > 0 && req.Capacity.SlotsFree <= 0,
			Streaming:   protocol == 3 && binding == sensor.BindingGRPC,
		})
	}
	if !id.Paused {
		data := heartbeatData(r, &req, 2)
		data.Protocol, data.Binding, data.FallbackReason = heartbeatTransport(r.Context(), &req)
		data.AdvisedSeconds, data.DoorbellAware = hints.NextHeartbeatSeconds, true
		if err := h.ingest.sensorService.UpdateHeartbeat(r.Context(), s.ID, data); err != nil {
			// As v1: the heartbeat answers even when the write failed.
			h.logger.Error("failed to update sensor heartbeat", "error", err, "sensor_id", s.ID)
		}
	}

	// A shared sensor has no tenant: the answer names none.
	var tenantID string
	if s.TenantID != nil {
		tenantID = s.TenantID.String()
	}
	resp := protov2.HeartbeatResponse{
		SensorID: s.ID.String(), TenantID: tenantID,
		Status: protov2.HeartbeatStatusOK, Actions: []string{}, CancelCommandIDs: []string{},
	}
	if id.Paused {
		resp.Status = protov2.HeartbeatStatusPaused
	}
	if h.ingest.doorbell != nil {
		resp.PendingJobs = hints.PendingJobs
		resp.ConfigVersion = hints.ConfigVersion
		resp.NextHeartbeatSeconds = hints.NextHeartbeatSeconds
		for _, a := range hints.Actions {
			resp.Actions = append(resp.Actions, string(a))
		}
	}
	if h.content != nil && !id.Paused {
		resp.ContentVersion = h.content.Version(r.Context(), s)
	}
	if ids := h.ingest.commandsToCancel(r.Context(), s, &req); len(ids) > 0 {
		resp.CancelCommandIDs = ids
		resp.Actions = append(resp.Actions, protov2.ActionCancel)
	}
	if !id.Paused {
		resp.StopCommandIDs = h.ingest.commandsToStop(r.Context(), s, &req)
	}
	// RFC-033: a sensor that registers manifests and echoes a digest the
	// platform does not have as current is asked to send it again.
	// With slim heartbeats switched off (SENSOR_SLIM_HEARTBEAT=false), a
	// slim one is asked for the manifest too: the answer says
	// omit_inventory false and the sensor goes back to full heartbeats.
	// A sensor whose stored manifest has items the platform did not know
	// when it was stored is asked once after the platform starts.
	if d := manifestDigestFor(&req, 2); !id.Paused && d != "" && h.ingest.sensorService.SupportsManifests() {
		recheck := h.ingest.sensorService.TakeManifestRecheck(s.ID)
		if d != s.ManifestDigest || (req.Tools == nil && !h.ingest.sensorService.SlimHeartbeat()) || recheck {
			resp.Actions = append(resp.Actions, protov2.ActionSendManifest)
		}
	}
	// research/26: a sensor that echoes a config report digest the platform
	// does not have as the stored one is asked to send its report again.
	if d := sensor.HeartbeatConfigDigest(sensor.ParseConfigReportSummary(req.ConfigReport)); !id.Paused && d != "" &&
		d != s.ConfigReportDigest && h.ingest.sensorService.SupportsConfigReports() {
		resp.Actions = append(resp.Actions, protov2.ActionSendConfigReport)
	}
	writeV2JSON(w, http.StatusOK, resp)
}

// PutConfigReport handles PUT /api/v2/sensor/config-report (research/26):
// the sensor stores the results of its preflight checks. The body is a
// JSON report (schema 1, at most protov2.MaxConfigReportBytes); it is
// sanitized, and what was dropped is listed, never an error.
func (h *SensorControlV2Handler) PutConfigReport(w http.ResponseWriter, r *http.Request) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || mt != protov2.MediaTypeJSON {
			protov2.NewProblem(protov2.ProblemUnsupportedMediaType).WithAccept(protov2.MediaTypeJSON).Write(w)
			return
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, protov2.MaxConfigReportBytes+1))
	if err != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	if len(raw) > protov2.MaxConfigReportBytes {
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(protov2.MaxConfigReportBytes).Write(w)
		return
	}
	if namesAnotherSensor(s, raw) {
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return
	}
	res, err := h.ingest.sensorService.RegisterConfigReport(r.Context(), s, raw)
	switch {
	case err == nil:
	case errors.Is(err, sensor.ErrConfigReportTooLarge):
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(protov2.MaxConfigReportBytes).Write(w)
		return
	case errors.Is(err, sensor.ErrConfigReportMalformed):
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	case errors.Is(err, sensor.ErrConfigReportInvalid):
		protov2.NewProblem(protov2.ProblemConfigReportInvalid).Write(w)
		return
	case errors.Is(err, sensorapp.ErrConfigReportSensorInactive):
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return
	case errors.Is(err, sensorapp.ErrConfigReportUnavailable):
		protov2.NewProblem(protov2.ProblemUnavailable).Write(w)
		return
	default:
		h.logger.Error("failed to store sensor config report", "sensor_id", s.ID, "error", err)
		protov2.NewProblem(protov2.ProblemInternal).Write(w)
		return
	}
	out := protov2.ConfigReportResponse{
		ConfigReportDigest: res.Digest,
		Changed:            res.Changed,
		Ignored:            make([]protov2.ConfigReportIgnored, 0, len(res.Ignored)),
	}
	for _, i := range res.Ignored {
		out.Ignored = append(out.Ignored, protov2.ConfigReportIgnored{Path: i.Path, Value: i.Value, Reason: i.Reason})
	}
	writeV2JSON(w, http.StatusOK, out)
}

// PutManifest handles PUT /api/v2/sensor/manifest (RFC-033): the sensor
// registers what it is. The body is a JSON manifest (schema 1, at most
// sensor.MaxManifestBytes); unknown members and unknown tools or
// capabilities are ignored and listed, never an error.
func (h *SensorControlV2Handler) PutManifest(w http.ResponseWriter, r *http.Request) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || mt != protov2.MediaTypeJSON {
			protov2.NewProblem(protov2.ProblemUnsupportedMediaType).WithAccept(protov2.MediaTypeJSON).Write(w)
			return
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, sensor.MaxManifestBytes+1))
	if err != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	if len(raw) > sensor.MaxManifestBytes {
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(sensor.MaxManifestBytes).Write(w)
		return
	}
	if namesAnotherSensor(s, raw) {
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return
	}
	res, err := h.ingest.sensorService.RegisterManifest(r.Context(), s, raw)
	switch {
	case err == nil:
	case errors.Is(err, sensor.ErrManifestTooLarge):
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(sensor.MaxManifestBytes).Write(w)
		return
	case errors.Is(err, sensor.ErrManifestSchemaUnsupported):
		protov2.NewProblem(protov2.ProblemManifestSchemaUnsupported).Write(w)
		return
	case errors.Is(err, sensor.ErrManifestInvalid):
		protov2.NewProblem(protov2.ProblemManifestInvalid).Write(w)
		return
	case errors.Is(err, sensorapp.ErrManifestSensorInactive):
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return
	case errors.Is(err, sensorapp.ErrManifestUnavailable):
		h.logger.Warn("sensor manifest not stored", "sensor_id", s.ID, "error", err)
		protov2.NewProblem(protov2.ProblemUnavailable).Write(w)
		return
	default:
		h.logger.Error("failed to register sensor manifest", "sensor_id", s.ID, "error", err)
		protov2.NewProblem(protov2.ProblemInternal).Write(w)
		return
	}
	out := protov2.ManifestResponse{
		ManifestDigest: res.Digest,
		Changed:        res.Changed,
		Policy:         manifestPolicyOut(res.Policy),
		Heartbeat:      protov2.ManifestHeartbeat{OmitInventory: res.OmitInventory},
		Accepted: protov2.ManifestAccepted{
			Tools:        nonNilStrings(res.AcceptedTools),
			Capabilities: nonNilStrings(res.AcceptedCapabilities),
		},
		Ignored: make([]protov2.ManifestIgnored, 0, len(res.Ignored)),
	}
	for _, i := range res.Ignored {
		out.Ignored = append(out.Ignored, protov2.ManifestIgnored{Path: i.Path, Value: i.Value, Reason: i.Reason})
	}
	writeV2JSON(w, http.StatusOK, out)
}

// GetManifest handles GET /api/v2/sensor/manifest (RFC-033 §6.12): the
// current manifest digest and the policy as it stands now, which the sensor
// re-reads when its heartbeat's config_version changes. 404
// manifest-not-found when it registered none.
func (h *SensorControlV2Handler) GetManifest(w http.ResponseWriter, r *http.Request) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	res, err := h.ingest.sensorService.ManifestState(s)
	if err != nil {
		protov2.NewProblem(protov2.ProblemManifestNotFound).Write(w)
		return
	}
	writeV2JSON(w, http.StatusOK, protov2.ManifestStateResponse{
		ManifestDigest: res.Digest,
		Policy:         manifestPolicyOut(res.Policy),
		Heartbeat:      protov2.ManifestHeartbeat{OmitInventory: res.OmitInventory},
	})
}

func manifestPolicyOut(p sensor.ManifestPolicy) protov2.ManifestPolicy {
	return protov2.ManifestPolicy{
		AllowedTools:        nonNilStrings(p.AllowedTools),
		AllowedCapabilities: nonNilStrings(p.AllowedCapabilities),
		MaxJobs:             p.MaxJobs,
	}
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// freeSlotsNow is how many scan commands the poll may offer the sensor: its
// free slots (effective capacity minus the commands it holds, narrowed by a
// fresh load report). The sensor was read when it authenticated, so the
// count is that of this request.
func freeSlotsNow(s *sensor.Sensor) *int {
	n := s.FreeSlots(time.Now())
	return &n
}

// heartbeatData maps a heartbeat body (v1 and v2 share it) to the service
// input, with the protocol the heartbeat arrived on and the client's
// User-Agent for the fleet's protocol telemetry (RFC-029 §5.3).
func heartbeatData(r *http.Request, req *HeartbeatRequest, protocol int) sensorapp.SensorHeartbeatData {
	return sensorapp.SensorHeartbeatData{
		Version:    req.Version,
		Hostname:   req.Hostname,
		InstanceID: req.InstanceID,
		// The connection's address under the trusted-proxy rule, so a sensor
		// cannot claim someone else's address.
		IPAddress:     getClientIP(r),
		CPUPercent:    req.CPUPercent,
		MemoryPercent: req.MemoryPercent,
		CurrentJobs:   req.ActiveJobs,
		Region:        req.Region,
		DiskReadMBPS:  req.DiskReadMBPS,
		DiskWriteMBPS: req.DiskWriteMBPS,
		NetworkRxMBPS: req.NetworkRxMBPS,
		NetworkTxMBPS: req.NetworkTxMBPS,
		Outbox:        req.Outbox.toOutboxStats(),
		UptimeSeconds: req.Uptime,
		Protocol:      protocol,
		UserAgent:     r.UserAgent(),
		Report:        req.capabilityReport(),
		Load:          req.loadReport(),
		// The SDK that reports its queue lists what it runs ("running",
		// left out when empty); one that does not renews everything it holds.
		Running:         req.Running,
		RunningReported: req.Queue != nil,
		Progress:        req.commandProgress(),
		Build:           req.buildReport(),
		// v1 has no manifest: its heartbeat is always the source.
		ManifestDigest: manifestDigestFor(req, protocol),
		Content:        slimContentFor(req, protocol),
		Control:        sensor.ParseControlReport(req.Control),
		// Untrusted; sanitized by the service before it is stored.
		LocalPolicy: req.LocalPolicy,
		// Untrusted; only a well-formed digest is stored.
		ConfigReport: sensor.ParseConfigReportSummary(req.ConfigReport),
		// Untrusted; read leniently, clamped and sanitized.
		LocalStore: sensor.ParseLocalStoreReport(req.LocalStore),
	}
}

// heartbeatTransport is the protocol, binding and fallback reason of a v2
// route heartbeat: protocol 3 and the binding the v3 server decided when the
// call was carried by protocol v3 (RFC-059), else protocol 2 on v2. The
// reason is the sensor's own report.
func heartbeatTransport(ctx context.Context, req *HeartbeatRequest) (protocol int, binding, reason string) {
	if t, ok := servedTransportFrom(ctx); ok {
		return 3, t.Binding, t.FallbackReason
	}
	if req.Transport != nil {
		reason = req.Transport.FallbackReason
	}
	return 2, sensor.BindingV2, reason
}

// slimContentFor is a v2 heartbeat's content block, bounded; nil on v1.
func slimContentFor(req *HeartbeatRequest, protocol int) []sensor.ReportedContent {
	if protocol < 2 || req.Content == nil {
		return nil
	}
	return req.Content[:min(len(req.Content), sensor.MaxReportedTools*sensor.MaxReportedContentPerTool)]
}

// manifestDigestFor is the manifest digest a v2 heartbeat echoes, bounded;
// "" on v1.
func manifestDigestFor(req *HeartbeatRequest, protocol int) string {
	if protocol < 2 || len(req.ManifestDigest) > maxManifestDigestLen {
		return ""
	}
	return req.ManifestDigest
}

// maxManifestDigestLen is "sha256:" + 64 hex characters.
const maxManifestDigestLen = 71

// =============================================================================
// Commands
// =============================================================================

// PollCommands handles GET /api/v2/sensor/commands?limit=n: the commands this
// sensor may claim now, in the fair dispatch order, claimed for it (claim-N)
// up to its free slots.
func (h *SensorControlV2Handler) PollCommands(w http.ResponseWriter, r *http.Request) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	limit := parseQueryInt(r.URL.Query().Get("limit"), 10)
	var (
		cmds []*commanddom.Command
		err  error
	)
	capacity := protov2.HasFeature(r.Header.Values(protov2.HeaderSensorFeatures), protov2.FeatureCapacity)
	switch {
	case s.IsShared() && !capacity:
		// A shared sensor only claims (claim-N): it is never shown the
		// organizations' queued work without taking it.
		protov2.NewProblem(protov2.ProblemScopeDenied).Write(w)
		return
	case s.IsShared():
		// The shared claim path: shared jobs of every organization, by the
		// authenticated shared sensor's identity only (shared_claim.go).
		cmds, err = h.commands.service.ClaimShared(r.Context(), command.SharedClaimInput{
			Sensor: s, Limit: limit, ReportedFree: freeSlotsNow(s),
		})
	default:
		// Claim-N, with or without the capacity feature: the listed
		// commands are claimed for this sensor, up to its free slots. A
		// sensor is never shown queued work it does not take, so it cannot
		// read or hold more of its organization's queue than it can run. A
		// client that does not send the feature claims each command by id
		// afterwards, which is then a replay of this claim.
		cmds, err = h.commands.service.Claim(r.Context(), command.ClaimInput{
			TenantID: s.TenantID.String(), SensorID: s.ID.String(),
			Capabilities: s.EffectiveCapabilities(), Limit: limit,
			MaxJobs: s.EffectiveMaxConcurrentJobs(), ReportedFree: freeSlotsNow(s),
		})
	}
	var held *command.SignerUnavailableError
	if errors.As(err, &held) {
		// The job signer is down: nothing is claimed, and the sensor is
		// told when to ask again instead of an error it would retry at once.
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(held.RetryAfter.Seconds()))))
		writeV2JSON(w, http.StatusOK, protov2.CommandList{Commands: []protov2.Command{}})
		return
	}
	if err != nil {
		h.internal(w, "commands", err)
		return
	}
	out := protov2.CommandList{Commands: make([]protov2.Command, 0, len(cmds))}
	for _, c := range cmds {
		out.Commands = append(out.Commands, toV2Command(c))
	}
	writeV2JSON(w, http.StatusOK, out)
}

// ClaimCommand handles POST /api/v2/sensor/commands/{command_id}/claim.
func (h *SensorControlV2Handler) ClaimCommand(w http.ResponseWriter, r *http.Request) {
	h.transition(w, r, command.TransitionClaim)
}

// StartCommand handles POST /api/v2/sensor/commands/{command_id}/start.
func (h *SensorControlV2Handler) StartCommand(w http.ResponseWriter, r *http.Request) {
	h.transition(w, r, command.TransitionStart)
}

// CompleteCommand handles POST /api/v2/sensor/commands/{command_id}/complete.
func (h *SensorControlV2Handler) CompleteCommand(w http.ResponseWriter, r *http.Request) {
	h.transition(w, r, command.TransitionComplete)
}

// ReleaseCommand handles POST /api/v2/sensor/commands/{command_id}/release
// (RFC-030 §5.12): the sensor that holds a claimed or running command hands
// it back, and it returns to the queue at once (pending, unpinned, zone kept)
// instead of waiting for the reaper. A draining sensor releases what it will
// not finish. A repeat of a release that already happened answers the
// command as it is now.
func (h *SensorControlV2Handler) ReleaseCommand(w http.ResponseWriter, r *http.Request) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	commandID := chi.URLParam(r, "command_id")
	if protov2.ValidateUUID(commandID) != nil {
		protov2.NewProblem(protov2.ProblemInvalidID).Write(w)
		return
	}
	tenantID, ok := h.commandTenant(w, r, s, commandID)
	if !ok {
		return
	}
	var req protov2.ReleaseRequest
	if !decodeControl(w, r, h.limits.MaxControlBodyBytes, &req) {
		return
	}
	res, err := h.commands.service.Release(r.Context(), command.ReleaseInput{
		TenantID: tenantID, SensorID: s.ID.String(), CommandID: commandID, Reason: req.Reason,
	})
	if err != nil {
		h.transitionFailed(w, "release", err)
		return
	}
	writeV2JSON(w, http.StatusOK, toV2Command(res.Command))
}

// FailCommand handles POST /api/v2/sensor/commands/{command_id}/fail.
func (h *SensorControlV2Handler) FailCommand(w http.ResponseWriter, r *http.Request) {
	h.transition(w, r, command.TransitionFail)
}

func (h *SensorControlV2Handler) transition(w http.ResponseWriter, r *http.Request, t command.Transition) {
	s := controlSensorForV2(w, r)
	if s == nil {
		return
	}
	commandID := chi.URLParam(r, "command_id")
	if protov2.ValidateUUID(commandID) != nil {
		protov2.NewProblem(protov2.ProblemInvalidID).Write(w)
		return
	}
	// A shared sensor ends a job only under the lease epoch it holds it
	// under: it states it (results binding, RFC-100 §8).
	if s.IsShared() && (t == command.TransitionComplete || t == command.TransitionFail) && leaseEpochHeader(r) == nil {
		protov2.NewProblem(protov2.ProblemCommandNotFound).Write(w)
		return
	}
	tenantID, ok := h.commandTenant(w, r, s, commandID)
	if !ok {
		return
	}
	in := command.TransitionInput{TenantID: tenantID, SensorID: s.ID.String(), CommandID: commandID,
		LeaseEpoch: leaseEpochHeader(r), KeyBound: s.KeyBound() && sensorIdentityFromContext(r.Context()).KeyBound()}
	failCode := scanrundom.FailureCommandFailed
	switch t {
	case command.TransitionComplete:
		var req protov2.CompleteRequest
		if !decodeControl(w, r, protov2.MaxCompleteBodyBytes, &req) {
			return
		}
		in.Result = req.Result
	case command.TransitionFail:
		var req protov2.FailRequest
		if !decodeControl(w, r, h.limits.MaxControlBodyBytes, &req) {
			return
		}
		in.ErrorMessage = req.ErrorMessage
		// A task whose every target is a name that no longer resolves did
		// not fail: it completes with per-target skips. A sensor that
		// predates the typed list says so in the message only.
		if res, ok := h.unresolvableCompletion(r.Context(), tenantID, s.ID.String(), commandID, req.ErrorMessage); ok {
			t = command.TransitionComplete
			in.Result = res
			break
		}
		// The same for a task refused under the sensor's local policy whose
		// every listed target is a name that does not resolve (the sensor
		// says so, or the platform's own state does): another sensor would
		// find the same, so the task is not re-queued, to this sensor or any
		// other.
		detail := req.ErrorMessage
		if req.Refusal != nil {
			detail = req.Refusal.Detail
		}
		if res, ok := h.unresolvableRefusalCompletion(r.Context(), tenantID, s.ID.String(), commandID, detail); ok {
			t = command.TransitionComplete
			in.Result = res
			break
		}
		failCode = sensorFailureCode(req.ErrorCode, req.Refusal != nil)
		if req.Refusal != nil {
			in.Refusal = &sensor.DispatchRefusal{Layer: req.Refusal.Layer, Rule: req.Refusal.Rule, Detail: req.Refusal.Detail}
		}
		if req.Failure != nil || req.ErrorCode != "" {
			rep := &command.InfraReport{ErrorCode: req.ErrorCode}
			if f := req.Failure; f != nil {
				rep.Class = f.Class
				rep.Evidence = commanddom.FailureEvidence{Tool: f.Evidence.Tool, ToolDigest: f.Evidence.ToolDigest,
					ContentDigest: f.Evidence.ContentDigest, Stage: f.Evidence.Stage, ExitCode: f.Evidence.ExitCode, Signal: f.Evidence.Signal}
			}
			in.Infra = rep
		}
	default:
		var ignored struct{}
		if !decodeControl(w, r, h.limits.MaxControlBodyBytes, &ignored) {
			return
		}
	}

	res, err := h.commands.service.Transition(r.Context(), t, in)
	if err != nil {
		h.transitionFailed(w, string(t), err)
		return
	}
	// Side effects run on the real transition only, never on a replay.
	if !res.Replayed {
		switch t {
		case command.TransitionStart:
			h.commands.triggerScanRunStarted(r.Context(), res.Command)
		case command.TransitionComplete:
			h.commands.triggerScanRunProgression(r.Context(), res.Command)
			h.commands.recordRunLog(res.Command, getClientIP(r), s.IsShared())
			h.commands.recordUnresolvableNames(r.Context(), res.Command)
			h.commands.triggerValidationEvidence(r.Context(), res.Command)
			h.commands.triggerSimulationFinalize(r.Context(), res.Command)
			h.commands.triggerCoverageAutoResolve(r.Context(), res.Command)
			h.commands.applyAnalysisResult(r.Context(), res.Command)
		case command.TransitionFail:
			// A refused job re-queued to another sensor has not failed.
			if res.Command.Status == commanddom.CommandStatusFailed {
				if res.Command.FailureCode != "" {
					failCode = res.Command.FailureCode
				}
				h.commands.OnCommandFailed(r.Context(), res.Command, res.Command.ErrorMessage, failCode)
			}
		}
	}
	writeV2JSON(w, http.StatusOK, toV2Command(res.Command))
}

// unresolvableCompletion returns the result to complete the command with
// when message reports that every target of the task was refused as
// unresolvable. Only a command the sensor holds and is running (or one
// already completed this way, a retried report) is converted; anything else
// takes the failure path.
func (h *SensorControlV2Handler) unresolvableCompletion(ctx context.Context, tenantID, sensorID, commandID, message string) (json.RawMessage, bool) {
	if _, _, ok := scanrundom.ParseUnresolvableRefusal(message); !ok {
		return nil, false
	}
	cmd, err := h.commands.service.Get(ctx, tenantID, commandID)
	if err != nil {
		return nil, false
	}
	return unresolvableResultFor(cmd, sensorID, message)
}

// unresolvableRefusalCompletion returns the result to complete the command
// with when detail (a local-policy refusal's detail) lists only names that
// do not resolve. The platform's resolution state is read for the command's
// own tenant only. A failed read keeps the refusal as it is.
func (h *SensorControlV2Handler) unresolvableRefusalCompletion(ctx context.Context, tenantID, sensorID, commandID, detail string) (json.RawMessage, bool) {
	if _, _, ok := scanrundom.ParseRefusedSummary(detail); !ok {
		return nil, false
	}
	cmd, err := h.commands.service.Get(ctx, tenantID, commandID)
	if err != nil {
		return nil, false
	}
	return unresolvableRefusalResult(ctx, cmd, tenantID, sensorID, detail, h.commands.resolution)
}

// unresolvableRefusalResult is unresolvableRefusalCompletion for a command
// already read; states is the platform's resolution state (nil: only the
// sensor's own word counts).
func unresolvableRefusalResult(ctx context.Context, cmd *commanddom.Command, tenantID, sensorID, detail string, states resolutionRecorder) (json.RawMessage, bool) {
	entries, total, ok := scanrundom.ParseRefusedSummary(detail)
	if !ok || cmd == nil || cmd.TenantID.String() != tenantID {
		return nil, false
	}
	var notResolving map[string]bool
	if states != nil {
		var denied []string
		for _, e := range entries {
			if e.Reason == scanrundom.SkipReasonDenied {
				denied = append(denied, e.Target)
			}
		}
		if len(denied) > 0 {
			var err error
			if notResolving, err = states.NotResolving(ctx, cmd.TenantID, denied); err != nil {
				return nil, false
			}
		}
	}
	hosts, ok := scanrundom.UnresolvableRefusal(entries, total, notResolving)
	if !ok {
		return nil, false
	}
	return unresolvableResultOf(cmd, sensorID, hosts, total)
}

// unresolvableResultFor is unresolvableCompletion for a command already read.
func unresolvableResultFor(cmd *commanddom.Command, sensorID, message string) (json.RawMessage, bool) {
	hosts, total, ok := scanrundom.ParseUnresolvableRefusal(message)
	if !ok {
		return nil, false
	}
	return unresolvableResultOf(cmd, sensorID, hosts, total)
}

// unresolvableResultOf is the completion of cmd, held by sensorID, with every
// target skipped as unresolvable (hosts of total).
func unresolvableResultOf(cmd *commanddom.Command, sensorID string, hosts []string, total int) (json.RawMessage, bool) {
	if cmd == nil || cmd.SensorID == nil || cmd.SensorID.String() != sensorID {
		return nil, false
	}
	switch cmd.Status {
	case commanddom.CommandStatusRunning:
	case commanddom.CommandStatusCompleted:
		if !scanrundom.IsSynthesizedUnresolvable(cmd.Result) {
			return nil, false
		}
	default:
		return nil, false
	}
	return scanrundom.UnresolvableCompletion(hosts, total), true
}

func (h *SensorControlV2Handler) transitionFailed(w http.ResponseWriter, route string, err error) {
	var invalid *command.InvalidTransitionError
	switch {
	case errors.Is(err, shared.ErrNotFound):
		protov2.NewProblem(protov2.ProblemCommandNotFound).Write(w)
	case errors.As(err, &invalid):
		protov2.NewProblem(protov2.ProblemInvalidTransition).WithState(invalid.State).Write(w)
	case errors.Is(err, command.ErrCommandClaimed), errors.Is(err, command.ErrEgressUnsupported):
		// A sensor that cannot honor its proxy pool is told the job is
		// not its own: it drops it, and the job waits for one that can.
		protov2.NewProblem(protov2.ProblemCommandClaimed).Write(w)
	case errors.Is(err, command.ErrTransitionConflict):
		protov2.NewProblem(protov2.ProblemTransitionConflict).Write(w)
	case errors.Is(err, command.ErrJobNotSigned):
		// Claims wait for the signer; nothing leaves unsigned.
		protov2.NewProblem(protov2.ProblemUnavailable).Write(w)
	default:
		h.internal(w, route, err)
	}
}

// leaseEpochHeader is the lease epoch a sensor states it holds the command
// under (X-OpenCTEM-Lease-Epoch, the lease_epoch it was given); nil when
// absent or not a number.
func leaseEpochHeader(r *http.Request) *int { return intHeader(r, protov2.HeaderLeaseEpoch) }

// intHeader is a non-negative integer header; nil when absent or malformed.
func intHeader(r *http.Request, name string) *int {
	v := strings.TrimSpace(r.Header.Get(name))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

// toV2Command is the v2 representation of a command.
func toV2Command(c *commanddom.Command) protov2.Command {
	out := protov2.Command{
		ID:             c.ID.String(),
		Type:           string(c.Type),
		Priority:       string(c.Priority),
		Status:         string(c.Status),
		Payload:        rawOrNull(c.Payload),
		CreatedAt:      c.CreatedAt.UTC(),
		ExpiresAt:      utcPtr(c.ExpiresAt),
		AcknowledgedAt: utcPtr(c.AcknowledgedAt),
		StartedAt:      utcPtr(c.StartedAt),
		CompletedAt:    utcPtr(c.CompletedAt),
		ErrorMessage:   c.ErrorMessage,
		Result:         rawOrNull(c.Result),
		LeaseEpoch:     c.LeaseEpoch,
		LeaseExpiresAt: utcPtr(c.LeaseExpiresAt),
		// Set only on the copy a claim hands out when jobs are signed.
		SignedJob: c.SignedJob,
	}
	if c.SensorID != nil {
		id := c.SensorID.String()
		out.SensorID = &id
	}
	return out
}

func rawOrNull(b json.RawMessage) json.RawMessage {
	if len(strings.TrimSpace(string(b))) == 0 {
		return json.RawMessage("null")
	}
	return b
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// =============================================================================
// Suppressions
// =============================================================================

// Suppressions handles GET /api/v2/sensor/suppressions (RFC-029 §4.5): the
// v1 document with a strong ETag; If-None-Match with it answers 304. A rule
// on an asset is listed only when the sensor reaches that asset
// (ingest sensor_reach.go): a sensor never learns another zone's assets or
// suppressed paths.
func (h *SensorControlV2Handler) Suppressions(w http.ResponseWriter, r *http.Request) {
	s := sensorForV2(w, r)
	if s == nil {
		return
	}
	list := protov2.SuppressionList{Rules: []protov2.SuppressionRule{}}
	rules, err := h.suppressions.service.ListActiveRules(r.Context(), *s.TenantID)
	if err != nil {
		h.internal(w, "suppressions", err)
		return
	}
	reachable, err := h.reachableRuleAssets(r, s, rules)
	if err != nil {
		h.internal(w, "suppressions", err)
		return
	}
	for _, rule := range rules {
		if rule.AssetID() != nil && !reachable[*rule.AssetID()] {
			continue
		}
		item := protov2.SuppressionRule{RuleID: rule.RuleID(), ToolName: rule.ToolName(), PathPattern: rule.PathPattern()}
		if rule.AssetID() != nil {
			a := rule.AssetID().String()
			item.AssetID = &a
		}
		if rule.ExpiresAt() != nil {
			e := rule.ExpiresAt().UTC().Format(time.RFC3339)
			item.ExpiresAt = &e
		}
		list.Rules = append(list.Rules, item)
	}
	list.Count = len(list.Rules)

	body, err := json.Marshal(list)
	if err != nil {
		h.internal(w, "suppressions", err)
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set(protov2.HeaderProtocol, strconv.Itoa(protov2.ProtocolVersion))
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", protov2.MediaTypeJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(body, '\n'))
}

// reachableRuleAssets returns which of the rules' assets the sensor reaches,
// in one lookup; without the ingest service it reaches none (fail closed).
func (h *SensorControlV2Handler) reachableRuleAssets(r *http.Request, s *sensor.Sensor, rules []*suppression.Rule) (map[shared.ID]bool, error) {
	var ids []shared.ID
	for _, rule := range rules {
		if rule.AssetID() != nil {
			ids = append(ids, *rule.AssetID())
		}
	}
	if len(ids) == 0 || h.ingest == nil || h.ingest.ingestService == nil {
		return map[shared.ID]bool{}, nil
	}
	return h.ingest.ingestService.SensorReachableAssets(r.Context(), s, ids)
}

// etagMatches implements the If-None-Match comparison for a strong tag: "*"
// or any listed tag equal to etag (a weak W/ prefix compares weakly).
func etagMatches(header, etag string) bool {
	for _, v := range strings.Split(header, ",") {
		v = strings.TrimPrefix(strings.TrimSpace(v), "W/")
		if v == "*" || v == etag {
			return true
		}
	}
	return false
}

// =============================================================================
// Fingerprint queries
// =============================================================================

// CheckFingerprints handles POST /api/v2/sensor/fingerprints/check.
func (h *SensorControlV2Handler) CheckFingerprints(w http.ResponseWriter, r *http.Request) {
	s := sensorForV2(w, r)
	if s == nil {
		return
	}
	var req protov2.FingerprintsCheckRequest
	if !decodeControl(w, r, h.limits.MaxControlBodyBytes*8, &req) || !h.withinFingerprintLimit(w, len(req.Fingerprints)) {
		return
	}
	resp := protov2.FingerprintsCheckResponse{Existing: []string{}, Missing: []string{}}
	if len(req.Fingerprints) > 0 {
		out, err := h.ingest.ingestService.CheckFingerprints(r.Context(), s, ingest.CheckFingerprintsInput{Fingerprints: req.Fingerprints})
		if err != nil {
			h.internal(w, "fingerprints_check", err)
			return
		}
		resp.Existing, resp.Missing = nonNil(out.Existing), nonNil(out.Missing)
	}
	writeV2JSON(w, http.StatusOK, resp)
}

// BaselineDiff handles POST /api/v2/sensor/fingerprints/baseline-diff.
func (h *SensorControlV2Handler) BaselineDiff(w http.ResponseWriter, r *http.Request) {
	s := sensorForV2(w, r)
	if s == nil {
		return
	}
	var req protov2.BaselineDiffRequest
	if !decodeControl(w, r, h.limits.MaxControlBodyBytes*8, &req) || !h.withinFingerprintLimit(w, len(req.Fingerprints)) {
		return
	}
	resp := protov2.BaselineDiffResponse{NewFingerprints: []string{}, PreExistingFingerprints: []string{}}
	if len(req.Fingerprints) > 0 {
		out, err := h.ingest.ingestService.BaselineDiff(r.Context(), s, ingest.BaselineDiffInput{
			Repository: req.Repository, BaseBranch: req.BaseBranch, Fingerprints: req.Fingerprints,
		})
		if err != nil {
			h.internal(w, "baseline_diff", err)
			return
		}
		resp.NewFingerprints, resp.PreExistingFingerprints = nonNil(out.New), nonNil(out.PreExisting)
		resp.BaseBranchScanned = out.BaseBranchKnown
	}
	writeV2JSON(w, http.StatusOK, resp)
}

func (h *SensorControlV2Handler) withinFingerprintLimit(w http.ResponseWriter, n int) bool {
	if n > h.limits.MaxFingerprintsPerRequest {
		protov2.NewProblem(protov2.ProblemTooManyItems).WithLimit(int64(h.limits.MaxFingerprintsPerRequest)).Write(w)
		return false
	}
	return true
}

// =============================================================================
// Key renewal
// =============================================================================

// RenewKey handles POST /api/v2/sensor/keys (RFC-029 §4.7): a fresh key for
// the calling sensor, shown once.
func (h *SensorControlV2Handler) RenewKey(w http.ResponseWriter, r *http.Request) {
	s := sensorForV2(w, r)
	if s == nil {
		return
	}
	var ignored struct{}
	if !decodeControl(w, r, h.limits.MaxControlBodyBytes, &ignored) {
		return
	}
	// The identity says which key was presented; renewal retires that key.
	key, expiresAt, err := h.ingest.sensorService.RenewAPIKey(r.Context(), sensorIdentityFromContext(r.Context()))
	if err != nil {
		if errors.Is(err, shared.ErrForbidden) {
			h.logger.Debug("sensor key renewal refused", "sensor_id", s.ID.String(), "error", err)
			protov2.NewProblem(protov2.ProblemRenewalRefused).Write(w)
			return
		}
		h.internal(w, "keys", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeV2JSON(w, http.StatusCreated, protov2.KeyResponse{APIKey: key, ExpiresAt: utcPtr(expiresAt)})
}

// BindKey handles POST /identity/bind (RFC-052 §4.8): a bearer-key sensor
// binds its own Ed25519 signing key and becomes key-bound; its API keys are
// retired. The tenant and sensor are those of the API key that
// authenticated the call, never of the body.
func (h *SensorControlV2Handler) BindKey(w http.ResponseWriter, r *http.Request) {
	s := sensorForV2(w, r)
	if s == nil {
		return
	}
	var req protov2.KeyBindRequest
	if !decodeControl(w, r, h.limits.MaxControlBodyBytes, &req) {
		return
	}
	pub, errPub := base64.RawURLEncoding.DecodeString(req.PublicKey)
	proof, errProof := base64.RawURLEncoding.DecodeString(req.Proof)
	if errPub != nil || errProof != nil {
		protov2.NewProblem(protov2.ProblemKeyBindRefused).Write(w)
		return
	}
	res, err := h.ingest.sensorService.BindSigningKey(r.Context(), sensorIdentityFromContext(r.Context()), sensorapp.KeyBindInput{
		PublicKey: pub, Proof: proof, IssuedAt: req.IssuedAt, ClientIP: getClientIP(r),
	})
	switch {
	case err == nil:
	case errors.Is(err, sensor.ErrKeyBindNeedsApproval):
		protov2.NewProblem(protov2.ProblemKeyBindApproval).Write(w)
		return
	case errors.Is(err, shared.ErrConflict), errors.Is(err, shared.ErrValidation):
		h.logger.Debug("sensor key bind refused", "sensor_id", s.ID.String(), "error", err)
		protov2.NewProblem(protov2.ProblemKeyBindRefused).Write(w)
		return
	default:
		h.internal(w, "identity-bind", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusCreated
	if res.Confirmed {
		status = http.StatusOK
	}
	writeV2JSON(w, status, protov2.KeyBindResponse{SensorID: res.SensorID.String(), TenantID: res.TenantID.String(),
		Name: res.Name, KeyID: res.KeyID})
}

// sensorFailureCode is the step error code of a sensor's fail: the sensor's
// structured code when it is one a sensor may report (scanrundom.
// SensorFailureCodes), POLICY_REFUSED for a structured policy refusal that
// was not re-queued, else COMMAND_FAILED (the message is then classified).
// The code only ever comes from the sensor that holds the command: the
// transition is fenced by tenant, sensor and lease epoch before this runs.
func sensorFailureCode(code string, refused bool) string {
	if scanrundom.SensorFailureCodes[code] {
		return code
	}
	if refused {
		return scanrundom.FailurePolicyRefused
	}
	return scanrundom.FailureCommandFailed
}
