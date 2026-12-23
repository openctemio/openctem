package handler

// Sensor protocol v2 results (RFC-026, docs/rfcs/RFC-026-sensor-results-ingest.md).
// The edge chain (internal/infra/http/middleware/ingest_v2.go) has verified
// the request before these handlers run; they only decide what the verified
// bytes may become and answer with the status resource or an RFC 9457
// problem. Every wire string comes from pkg/sensorproto/v2.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/relay"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// SensorResultsV2Handler serves /api/v2/sensor.
type SensorResultsV2Handler struct {
	receiver *ingest.V2Receiver
	sensors  *sensorapp.SensorService
	logger   *logger.Logger
	// features are the RFC-029 control-plane features mounted next to the
	// results routes, listed on hello.
	features []string
	// ciKeys refuses a CI sensor's key when the organization requires OIDC
	// for CI (nil: no such policy).
	ciKeys CIRunnerKeyPolicy
	// transportV3 is listed on hello when protocol v3 is served (RFC-059);
	// called per hello because the gRPC endpoint is advertised only while
	// its self-probe passes.
	transportV3 func() *protov2.TransportV3
	// signedJobs lists the job signer keys on hello; nil when jobs are
	// not signed.
	signedJobs func(ctx context.Context) *protov2.SignedJobs
}

// SetTransportV3 lists protocol v3 on hello (nil: not served).
func (h *SensorResultsV2Handler) SetTransportV3(t *protov2.TransportV3) {
	if t == nil {
		h.transportV3 = nil
		return
	}
	h.SetTransportV3Func(func() *protov2.TransportV3 { c := *t; return &c })
}

// SetTransportV3Func lists what f returns on every hello (nil: not served).
func (h *SensorResultsV2Handler) SetTransportV3Func(f func() *protov2.TransportV3) { h.transportV3 = f }

// SetSignedJobs lists the job signer's keys on hello (nil: jobs are not
// signed). keys is called per hello and should answer from a cache.
func (h *SensorResultsV2Handler) SetSignedJobs(keys func(ctx context.Context) *protov2.SignedJobs) {
	h.signedJobs = keys
}

// CIRunnerKeyPolicy refuses the key of a CI (one-shot) sensor when its
// organization requires OIDC for CI (cirun.RunnerKeyPolicy).
type CIRunnerKeyPolicy interface {
	Refused(ctx context.Context, s *sensor.Sensor, clientIP, userAgent string) bool
}

// SetCIRunnerKeyPolicy wires the "OIDC required for CI" policy.
func (h *SensorResultsV2Handler) SetCIRunnerKeyPolicy(p CIRunnerKeyPolicy) { h.ciKeys = p }

// SetControlFeatures lists the RFC-029 features served beside the results
// routes on hello (RFC-029 §4.2).
func (h *SensorResultsV2Handler) SetControlFeatures(features []string) {
	h.features = append([]string(nil), features...)
}

// NewSensorResultsV2Handler builds the handler.
func NewSensorResultsV2Handler(receiver *ingest.V2Receiver, sensors *sensorapp.SensorService, log *logger.Logger) *SensorResultsV2Handler {
	return &SensorResultsV2Handler{receiver: receiver, sensors: sensors, logger: log.With("handler", "sensor-results-v2")}
}

// Limits are the limits the receiver enforces, for the edge chain.
func (h *SensorResultsV2Handler) Limits() protov2.Limits { return h.receiver.Limits() }

// Authenticate is the only authenticator of the v2 route group (RFC-023
// C-2): a sensor key in Authorization: Bearer or X-API-Key. A user JWT, a
// session cookie or an oct_ key is not a sensor key and gets 401. A disabled
// sensor is refused on every v2 route (the v1 doorbell exception does not
// exist here) except POST /heartbeat, which answers it with the pause action
// (RFC-029 §4.1: every v2 sensor acts on the doorbell), and GET /hello, so a
// paused sensor keeps negotiating v2 and reaches that heartbeat. The refusal
// is the generic problem; the reason is logged.
func (h *SensorResultsV2Handler) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A signed request (key-bound sensor, RFC-052) is decided by its
		// signature alone; only an unsigned one may present a bearer key.
		id, signed, err := authenticateSigned(r, h.sensors, getClientIP(r), time.Now())
		switch {
		case err == nil:
			r = signed
		case errors.Is(err, errNotSigned):
			key := extractAPIKey(r)
			if key == "" {
				protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
				return
			}
			id, err = h.sensors.AuthenticateIdentityFrom(r.Context(), key, getClientIP(r))
		}
		// A relayed request names the sensor of the route it came in on
		// (X-Relay-Sensor, set by the relay connector). Whatever credential
		// it carries, it must be that sensor's: the signed path refuses a
		// mismatch already (authenticateSigned), and so does a bearer key.
		if err == nil && relayedForAnother(r, id.Sensor) {
			err = errSignedRefused
		}
		if err == nil && id.Paused && !isV2HeartbeatRequest(r) && !isV2HelloRequest(r) {
			err = errSensorPaused
		}
		if writeClockSkew(w, r, err, h.logger) {
			return
		}
		if err != nil || id.Sensor == nil {
			h.logger.Debug("v2 authentication failed", "reason", sensorAuthFailureReason(err))
			protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
			return
		}
		if h.ciKeys != nil && h.ciKeys.Refused(r.Context(), id.Sensor, getClientIP(r), r.UserAgent()) {
			protov2.NewProblem(protov2.ProblemCIOIDCRequired).Write(w)
			return
		}
		ctx := context.WithValue(r.Context(), sensorContextKey, id.Sensor)
		ctx = context.WithValue(ctx, sensorIdentityContextKey, id)
		// A shared sensor (scope instance) has no tenant and never gets a
		// tenant context.
		if id.Sensor.TenantID != nil && !id.Sensor.IsShared() {
			ctx = context.WithValue(ctx, middleware.TenantIDKey, id.Sensor.TenantID.String())
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// isV2HeartbeatRequest reports whether r is the v2 heartbeat, the one route a
// disabled sensor may reach (to be told to pause).
func isV2HeartbeatRequest(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == protov2.PathPrefix+protov2.HeartbeatPath
}

// isV2HelloRequest reports whether r is GET /hello (protocol level, features
// and limits; nothing about the tenant).
func isV2HelloRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == protov2.PathPrefix+protov2.HelloPath
}

// SensorKey returns the authenticated sensor's id, for per-sensor limits.
func SensorKey(r *http.Request) string {
	if s := SensorFromContext(r.Context()); s != nil {
		return s.ID.String()
	}
	return ""
}

// target reads the path ids and the sensor; ok is false when a problem was
// written.
func (h *SensorResultsV2Handler) target(w http.ResponseWriter, r *http.Request) (ingest.V2Target, bool) {
	s := SensorFromContext(r.Context())
	if s == nil {
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
		return ingest.V2Target{}, false
	}
	t := ingest.V2Target{Sensor: s, ReportID: chi.URLParam(r, "report_id"), CommandID: chi.URLParam(r, "command_id"),
		UserAgent: r.UserAgent(), LeaseEpoch: leaseEpochHeader(r),
		EpochPromised: protov2.HasFeature(r.Header.Values(protov2.HeaderSensorFeatures), protov2.FeatureResultsLeaseEpoch)}
	if protov2.ValidateUUID(t.ReportID) != nil || (t.CommandID != "" && protov2.ValidateUUID(t.CommandID) != nil) {
		protov2.NewProblem(protov2.ProblemInvalidID).Write(w)
		return ingest.V2Target{}, false
	}
	// Late provenance (ingest/v2_late.go): read only on the unbound form; a
	// value that is not a UUID or an epoch is ignored like an absent header.
	if t.CommandID == "" {
		if c := strings.TrimSpace(r.Header.Get(protov2.HeaderLateCommand)); protov2.ValidateUUID(c) == nil {
			t.LateCommand = c
			t.LateLeaseEpoch = intHeader(r, protov2.HeaderLateLeaseEpoch)
		}
	}
	return t, true
}

// PutReport handles PUT /results/{report_id} and the command-bound form: a
// whole report in one request, committed implicitly.
func (h *SensorResultsV2Handler) PutReport(w http.ResponseWriter, r *http.Request) {
	h.put(w, r, "put_report", 0, true)
}

// PutSegment handles PUT /results/{report_id}/segments/{seq} and the
// command-bound form.
func (h *SensorResultsV2Handler) PutSegment(w http.ResponseWriter, r *http.Request) {
	seq, err := protov2.ParseSegmentSeq(chi.URLParam(r, "seq"), h.receiver.Limits().MaxSegmentsPerReport)
	if err != nil {
		h.fail(w, "put_segment", &ingest.V2ReportError{Problem: protov2.ProblemInvalidID})
		return
	}
	h.put(w, r, "put_segment", seq, false)
}

func (h *SensorResultsV2Handler) put(w http.ResponseWriter, r *http.Request, route string, seq int, whole bool) {
	t, ok := h.target(w, r)
	if !ok {
		return
	}
	body := middleware.V2BodyFromContext(r.Context())
	if body == nil {
		// The edge chain did not run: a wiring fault, never a sensor fault.
		h.logger.Error("v2 results route mounted without the edge chain")
		h.fail(w, route, errors.New("no verified body"))
		return
	}
	metrics.IngestV2Bytes.WithLabelValues("encoded").Observe(float64(len(body.Encoded)))
	metrics.IngestV2Bytes.WithLabelValues("decoded").Observe(float64(len(body.Decoded)))
	res, err := h.receiver.Put(r.Context(), t, seq, whole, ingest.V2Body{Decoded: body.Decoded, Digest: body.Digest})
	if err != nil {
		h.fail(w, route, err)
		return
	}
	h.writeStatus(w, res)
}

// Commit handles POST /results/{report_id}/commit and the command-bound form.
func (h *SensorResultsV2Handler) Commit(w http.ResponseWriter, r *http.Request) {
	const route = "commit"
	t, ok := h.target(w, r)
	if !ok {
		return
	}
	var req protov2.CommitRequest
	raw, err := readSmallBody(r, 1<<20)
	if err != nil || ingest.CheckIJSON(raw, 4) != nil || decodeStrict(raw, &req) != nil {
		h.fail(w, route, &ingest.V2ReportError{Problem: protov2.ProblemInvalidRequest})
		return
	}
	res, err := h.receiver.Commit(r.Context(), t, req)
	if err != nil {
		h.fail(w, route, err)
		return
	}
	h.writeStatus(w, res)
}

// Status handles GET /results/{report_id}.
func (h *SensorResultsV2Handler) Status(w http.ResponseWriter, r *http.Request) {
	const route = "status"
	t, ok := h.target(w, r)
	if !ok {
		return
	}
	st, err := h.receiver.Status(r.Context(), t)
	if err != nil {
		h.fail(w, route, err)
		return
	}
	if !st.State.IsFinal() {
		w.Header().Set(protov2.HeaderRetryAfter, protov2.StatusRetryAfterSeconds)
	}
	h.writeJSON(w, http.StatusOK, st)
}

// Abandon handles DELETE /results/{report_id}.
func (h *SensorResultsV2Handler) Abandon(w http.ResponseWriter, r *http.Request) {
	const route = "abandon"
	t, ok := h.target(w, r)
	if !ok {
		return
	}
	if err := h.receiver.Abandon(r.Context(), t); err != nil {
		h.fail(w, route, err)
		return
	}
	w.Header().Set(protov2.HeaderProtocol, strconv.Itoa(protov2.ProtocolVersion))
	w.WriteHeader(http.StatusNoContent)
}

// Hello handles GET /hello: protocol level, features and limits (RFC-023 C3).
// Protocol v3 is offered only to a sensor v3 serves (TenantSensor): one that
// is refused there takes no weaker transport and would do no work.
func (h *SensorResultsV2Handler) Hello(w http.ResponseWriter, r *http.Request) {
	hello := protov2.NewHello(h.receiver.Limits(), h.features...)
	if s := SensorFromContext(r.Context()); h.transportV3 != nil && (s == nil || TenantSensor(s)) {
		hello.TransportV3 = h.transportV3()
	}
	if h.signedJobs != nil {
		hello.SignedJobs = h.signedJobs(r.Context())
	}
	h.writeJSON(w, http.StatusOK, hello)
}

func (h *SensorResultsV2Handler) writeStatus(w http.ResponseWriter, res *ingest.PutResult) {
	w.Header().Set("Location", protov2.ReportLocation(res.Status.ReportID))
	code := http.StatusOK
	if res.Created {
		code = http.StatusAccepted
	}
	if !res.Status.State.IsFinal() {
		w.Header().Set(protov2.HeaderRetryAfter, protov2.StatusRetryAfterSeconds)
	}
	h.writeJSON(w, code, res.Status)
}

func (h *SensorResultsV2Handler) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", protov2.MediaTypeJSON)
	w.Header().Set(protov2.HeaderProtocol, strconv.Itoa(protov2.ProtocolVersion))
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers an error: a *V2ReportError is its problem; anything else is a
// server fault (500, retryable) and is logged, never echoed.
func (h *SensorResultsV2Handler) fail(w http.ResponseWriter, route string, err error) {
	var re *ingest.V2ReportError
	if errors.As(err, &re) {
		p := protov2.NewProblem(re.Problem).WithErrors(re.Errors)
		if re.RetryAfter > 0 {
			// Jittered so sensors refused together do not come back
			// together (a burst of scheduled runs finishing at once).
			w.Header().Set(protov2.HeaderRetryAfter, strconv.Itoa(middleware.JitteredRetryAfter(re.RetryAfter)))
		}
		if p.Status == http.StatusRequestEntityTooLarge {
			p.WithLimit(h.limitFor(re.Problem))
		}
		p.Write(w)
		return
	}
	h.logger.Error("v2 results request failed", "route", route, "error", sanitizeLogField(err.Error()))
	protov2.NewProblem(protov2.ProblemInternal).Write(w)
}

func (h *SensorResultsV2Handler) limitFor(p protov2.ProblemType) int64 {
	l := h.receiver.Limits()
	if p == protov2.ProblemReportTooLarge {
		return int64(l.MaxFindingsPerSegment)
	}
	return l.MaxContentBytes
}

// readSmallBody reads a small JSON body (the commit request) with a cap.
func readSmallBody(r *http.Request, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, errCommitBodyTooLarge
	}
	return raw, nil
}

var errCommitBodyTooLarge = errors.New("commit body too large")

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// relayedForAnother reports whether r is a relayed request (the relay
// connector names the sensor of the route it arrived on) whose credential
// belongs to a different sensor, or to none.
func relayedForAnother(r *http.Request, s *sensor.Sensor) bool {
	want := r.Header.Get(relay.HeaderRelaySensor)
	return want != "" && (s == nil || want != s.ID.String())
}
