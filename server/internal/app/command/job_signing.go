package command

// Signed jobs at claim time: every command a claim hands a sensor carries
// an envelope from the separate signer, or is not handed out at all.
// Design: docs/rfcs/RFC-040-platform-sensor-mutual-distrust.md §5.6;
// wire format: docs/architecture/job-signing.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jobsign"
)

// JobSigner asks the signer to sign a job statement and returns the DSSE
// envelope (JSON). An error means the command must not leave unsigned.
type JobSigner interface {
	SignJob(ctx context.Context, st jobsign.Statement) (json.RawMessage, error)
}

// ErrJobRefused is returned by a JobSigner whose signer refused the
// statement (as opposed to being unreachable).
var ErrJobRefused = errors.New("job signer refused the statement")

// ErrJobNotSigned: a signer is configured and did not sign the command, so
// it was not handed to the sensor (fail closed).
var ErrJobNotSigned = errors.New("command not signed")

// WithJobSigner makes every claim (claim-N and the claim by id) carry a
// signed job, and hand out nothing the signer did not sign. Without it
// claims are as before.
func WithJobSigner(j JobSigner) Option {
	return func(s *Service) { s.jobs = j }
}

// Unclaimer is the repository side of taking back a claim the signer did
// not sign (CommandRepository).
type Unclaimer interface {
	// UnclaimForSensor returns an acknowledged command held by sensorID to
	// pending; keepPin keeps it addressed to sensorID (it was pinned to that
	// sensor before the claim), otherwise it is unpinned. False when the
	// command is no longer acknowledged by sensorID.
	UnclaimForSensor(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) (bool, error)
}

// PlatformUnclaimer is Unclaimer for a take-back whose cause is the
// platform's (the signer is down, delivery failed): the command returns to
// pending without counting a return to the queue (requeue_count) or getting
// its backoff, so a platform outage never uses up a job's re-queues.
type PlatformUnclaimer interface {
	UnclaimForPlatform(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) (bool, error)
}

// SignsJobs reports whether claims carry signed jobs.
func (s *Service) SignsJobs() bool { return s.jobs != nil }

// DeliveryPayload is the payload exactly as a v2 response carries it: the
// compact JSON encoding/json writes for a json.RawMessage, "null" when
// empty. payload_sha256 is computed over these bytes, and the command
// handed out carries them, so the digest matches what the sensor reads.
func DeliveryPayload(payload json.RawMessage) json.RawMessage {
	if len(payload) == 0 {
		return json.RawMessage("null")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}

// InstanceZoneSource returns the instance scan zone a shared job's signed
// statement names (nil: the job has none).
type InstanceZoneSource interface {
	StatementZoneFor(ctx context.Context, tenantID, commandID shared.ID) (*jobsign.StatementZone, error)
}

// SetInstanceZoneSource wires the instance scan zones of shared jobs.
// Without it a shared job carries no zone, and the signer refuses its
// internal targets.
func (s *Service) SetInstanceZoneSource(z InstanceZoneSource) { s.instanceZones = z }

// signJob returns a copy of c with its delivery payload and the signer's
// envelope for sensorID, or ErrJobNotSigned.
func (s *Service) signJob(ctx context.Context, sensorID string, c *commanddom.Command, limits bool) (*commanddom.Command, error) {
	// The packs and generated lists the job pins join the payload first, so
	// the signature covers them (content_pin.go).
	pinned, pins, err := s.pinContent(ctx, c)
	if err != nil {
		return nil, s.contentNotSigned(c, sensorID, err)
	}
	c = pinned
	payload := DeliveryPayload(c.Payload)
	if err := s.checkPinnedContent(ctx, c, payload); err != nil {
		return nil, s.contentNotSigned(c, sensorID, err)
	}
	// The deny list in the form this sensor reads (web_scope_delivery.go).
	payload, err = webScopeDelivery(payload, s.sensorReadsWildcard(ctx, c, sensorID))
	if err != nil {
		s.logger.Warn("web scope not readable; command not handed to the sensor",
			"command_id", c.ID.String(), "sensor_id", sensorID, "error", err)
		// Fixed sentence; the cause is logged above, not shown.
		return nil, contentNotSignedError{cause: jobFault(err)}
	}
	now := s.now().UTC()
	expires := now.Add(jobsign.MaxTTL)
	if c.ExpiresAt != nil && c.ExpiresAt.After(now) && c.ExpiresAt.Before(expires) {
		expires = c.ExpiresAt.UTC()
	}
	targets := commanddom.PayloadTargets(payload)
	if targets == nil {
		targets = []string{}
	}
	// The custom templates are listed by digest: the signer signs only
	// versions in its ledger, and a sensor trusts exactly these bytes.
	templates, err := commanddom.PayloadTemplateDigests(payload)
	if err != nil {
		s.logger.Warn("command with an undecodable custom template; not handed to the sensor",
			"command_id", c.ID.String(), "sensor_id", sensorID)
		return nil, fmt.Errorf("%w: %w", ErrJobNotSigned, jobFault(err))
	}
	var lims []jobsign.Limit
	if limits {
		// The sensor enforces scope limits: the statement carries those of
		// the targets only limited entries cover (the signer checks each
		// against its ledger).
		if lims, err = s.statementLimits(ctx, c, targets); err != nil {
			s.logger.Warn("scope limits not computed; command not handed to the sensor",
				"command_id", c.ID.String(), "sensor_id", sensorID, "error", err)
			return nil, fmt.Errorf("%w: scope limits: %w", ErrJobNotSigned, jobFault(err))
		}
	}
	st := jobsign.Statement{
		Kind:          jobsign.Kind,
		TenantID:      c.TenantID.String(),
		SensorID:      sensorID,
		CommandID:     c.ID.String(),
		CommandType:   string(c.Type),
		Tool:          commanddom.PayloadTool(payload),
		PayloadSHA256: jobsign.PayloadDigest(payload),
		Targets:       targets,
		Templates:     templates,
		Content:       jobsign.PayloadContentRefs(payload),
		Limits:        lims,
		LeaseEpoch:    c.LeaseEpoch,
		IssuedAt:      now,
		ExpiresAt:     expires,
	}
	// A job queued for shared sensors is signed for a shared sensor: the
	// signer applies the shared-job rules, and only a shared sensor runs it.
	if c.IsPlatformJob {
		st.SensorScope = jobsign.SensorScopeInstance
		// A shared job inside an instance scan zone carries the zone's id
		// and ranges in the signed statement, never in the payload: the
		// signer checks them against its own zone ledger and the sensor
		// reaches private addresses only inside them.
		if s.instanceZones != nil {
			zone, err := s.instanceZones.StatementZoneFor(ctx, c.TenantID, c.ID)
			if err != nil {
				s.logger.Warn("instance scan zone not read; shared job not handed to the sensor",
					"command_id", c.ID.String(), "sensor_id", sensorID, "error", err)
				return nil, fmt.Errorf("%w: instance scan zone: %w", ErrJobNotSigned, jobFault(err))
			}
			st.Zone = zone
		}
	}
	env, err := s.jobs.SignJob(ctx, st)
	if err != nil {
		outcome := "unavailable"
		if errors.Is(err, ErrJobRefused) {
			outcome = "refused"
			reason := "other"
			var rf *jobsign.RefusalError
			if errors.As(err, &rf) {
				reason = rf.Reason
			}
			metrics.SignerRefusalsTotal.WithLabelValues(reason).Inc()
		}
		metrics.JobSigningTotal.WithLabelValues(outcome).Inc()
		s.logger.Warn("command not signed; not handed to the sensor",
			"command_id", c.ID.String(), "sensor_id", sensorID, "outcome", outcome, "error", err)
		return nil, fmt.Errorf("%w: %w", ErrJobNotSigned, err)
	}
	metrics.JobSigningTotal.WithLabelValues("signed").Inc()
	s.recordPins(ctx, c, pins)
	cp := *c
	cp.Payload = payload
	cp.SignedJob = env
	return &cp, nil
}

// contentNotSigned is the error of a job whose content could not be pinned:
// permanent when the platform refuses it (ErrContentRefused), else transient.
func (s *Service) contentNotSigned(c *commanddom.Command, sensorID string, err error) error {
	s.logger.Warn("job content not pinned; command not handed to the sensor",
		"command_id", c.ID.String(), "sensor_id", sensorID, "refused", errors.Is(err, ErrContentRefused), "error", err)
	return contentNotSignedError{cause: jobFault(err)}
}

// contentNotSignedError is ErrJobNotSigned with the pinning failure kept for
// errors.Is and errors.As. Its text is the fixed sentence: the cause is logged,
// never formatted into what a caller shows.
type contentNotSignedError struct{ cause error }

func (e contentNotSignedError) Error() string { return ErrJobNotSigned.Error() }

func (e contentNotSignedError) Unwrap() []error { return []error{ErrJobNotSigned, e.cause} }

// signClaimed signs each claimed command for sensorID. A command the signer
// does not sign is taken back (pending again, pinned only if it was pinned
// to the sensor before the claim) and left out: the sensor gets no unsigned
// work. pinned says which commands were pinned before the claim.
func (s *Service) signClaimed(ctx context.Context, tenantID shared.ID, sensorID string,
	cmds []*commanddom.Command, pinned map[shared.ID]bool,
) []*commanddom.Command {
	if s.jobs == nil {
		// Unsigned delivery still never carries the platform-only key.
		out := cmds[:0:0]
		for _, c := range cmds {
			p, err := webScopeDelivery(c.Payload, s.sensorReadsWildcard(ctx, c, sensorID))
			if err != nil {
				s.logger.Warn("web scope not readable; command not handed to the sensor", "command_id", c.ID.String(), "error", err)
				s.takeBackForError(ctx, jobFault(err), tenantID, c.ID, sensorID, pinned[c.ID])
				continue
			}
			cp := *c
			cp.Payload = p
			out = append(out, &cp)
		}
		return out
	}
	run := &signRun{}
	out := cmds[:0:0]
	for _, c := range cmds {
		if signed := s.signOne(ctx, run, tenantID, sensorID, c, pinned[c.ID]); signed != nil {
			out = append(out, signed)
		}
	}
	return out
}

// signRun is what the commands of one claim share while they are signed: the
// signer did not answer for an earlier one, and whether each organization's
// scope limits are enforced (read once).
type signRun struct {
	down   bool
	limits map[shared.ID]bool
}

// signOne signs one command of a claim, or takes it back and returns nil.
// The ceiling reached a moment ago for the command's organization or for the
// sensor (signer_rate.go) holds it back without asking the signer; so does an
// outage found for an earlier command of the claim (free, the failure is the
// platform's). It is the unit a shared claim signs in turns.
func (s *Service) signOne(ctx context.Context, run *signRun, tenantID shared.ID, sensorID string,
	c *commanddom.Command, pinned bool,
) *commanddom.Command {
	if s.rateHeld(tenantID, sensorID) != nil {
		s.takeBackForRate(ctx, tenantID, c, sensorID, pinned)
		return nil
	}
	if run.down {
		metrics.JobSigningTotal.WithLabelValues("unavailable").Inc()
		s.unclaimPlatformWide(ctx, tenantID, c.ID, sensorID, pinned)
		return nil
	}
	limits, known := run.limits[tenantID]
	if !known {
		limits = s.enforcesLimitsFor(ctx, tenantID, sensorID)
		if run.limits == nil {
			run.limits = map[shared.ID]bool{}
		}
		run.limits[tenantID] = limits
	}
	started := s.clock()
	signed, err := s.signJob(ctx, sensorID, c, limits)
	if err != nil {
		down, _ := s.unsigned(ctx, err, c, sensorID, pinned, started, true)
		run.down = run.down || down
		return nil
	}
	s.signer.succeeded(started)
	s.freeTakeBacks.handedOut(tenantID, c.ID, s.clock())
	return signed
}

// unsigned takes back a command signJob did not sign, by what the error says,
// and reports whether the signer is down (claims then hold, signer_breaker.go)
// or its rate ceiling was reached (limited: signer_rate.go).
//
//   - The signer did not answer (ErrSignerDown): free, never counted, and
//     claims hold. The only cause that opens the breaker.
//   - The signer refused the statement: it is up. The take-back is charged to
//     the job as a return to the queue; a refusal for good, and content the
//     platform will not pin, fail the job now (failPermanent).
//   - The signer's rate ceiling (429): free, never counted, no breaker; the
//     organization (or sensor) waits a moment and the job is withheld with
//     signer_rate_limited (signer_rate.go).
//   - Anything else (a cause tied to the job, or a read of the database or
//     policy): free, counted towards the bound on free take-backs
//     (takeBackForError). It never opens the breaker and never stops the
//     rest of the claim.
func (s *Service) unsigned(ctx context.Context, err error, c *commanddom.Command, sensorID string,
	keepPin bool, started time.Time, failPermanent bool,
) (down, limited bool) {
	if signerDown(err) {
		s.signer.failed(s.clock())
		s.unclaimPlatformWide(ctx, c.TenantID, c.ID, sensorID, keepPin)
		return true, false
	}
	if rf := rateRefusal(err); rf != nil {
		// The signer answered: its rate ceiling for this organization or
		// sensor was reached. The job is not at fault and nothing is down.
		s.signer.succeeded(started)
		s.pauseRate(c.TenantID, sensorID, rf)
		s.takeBackForRate(ctx, c.TenantID, c, sensorID, keepPin)
		return false, true
	}
	refused := errors.Is(err, ErrJobRefused)
	if refused {
		// The signer answered, with a refusal: it is up.
		s.signer.succeeded(started)
	}
	if !refused && !errors.Is(err, ErrContentRefused) && !errors.Is(err, commanddom.ErrTemplateContent) {
		s.takeBackForError(ctx, err, c.TenantID, c.ID, sensorID, keepPin)
		return false, false
	}
	s.unclaim(ctx, c.TenantID, c.ID, sensorID, keepPin)
	if !failPermanent {
		return false, false
	}
	switch rf := permanentRefusal(err); {
	case rf != nil:
		// The signer's ledger does not authorize this job: it would
		// refuse it on every claim. Fail it with the reason.
		s.failAtClaim(ctx, c, signerRefusedMessage(rf), FailureSignerRefused)
	case errors.Is(err, ErrContentRefused):
		var cr *ContentRefusedError
		reason := "the job's content cannot be pinned"
		if errors.As(err, &cr) {
			reason = cr.Reason
		}
		s.failAtClaim(ctx, c, truncateUTF8(FailureSignerRefused+": content: "+reason, MaxFailErrorMessageBytes), FailureSignerRefused)
	case errors.Is(err, commanddom.ErrTemplateContent):
		s.failAtClaim(ctx, c, truncateUTF8(FailureSignerRefused+": "+err.Error(), MaxFailErrorMessageBytes), FailureSignerRefused)
	}
	return false, false
}

// signerDown reports whether a signing error is the signer not answering. It
// is a positive test of one typed error: any other error, including one added
// later, is not an outage and does not hold claims.
func signerDown(err error) bool { return errors.Is(err, ErrSignerDown) }

// FailureSignerRefused: the job signer refused the job for good (outside
// its scope ledger); the command is failed with the reason.
const FailureSignerRefused = scanrundom.FailureSignerRefused

// permanentRefusal is the signer's refusal in err when the signer will
// refuse the job again as its ledger stands (RFC-040 §5.6 point 4).
func permanentRefusal(err error) *jobsign.RefusalError {
	var rf *jobsign.RefusalError
	if errors.As(err, &rf) && rf.Permanent() {
		return rf
	}
	return nil
}

// signerRefusedMessage is the error recorded on a command the signer
// refused for good.
func signerRefusedMessage(rf *jobsign.RefusalError) string {
	msg := FailureSignerRefused + ": the job signer refused to sign this job (" + rf.Reason + "): " + rf.Detail +
		". The organization's approved scope in the signer's ledger does not allow it."
	return truncateUTF8(msg, MaxFailErrorMessageBytes)
}

// unclaim takes back a claim that was not signed. A failure is logged: the
// command then waits for its lease to expire, still never unsigned. The
// take-back counts as a return to the queue (requeue_count and its backoff):
// use unclaimPlatform when the cause is the platform's.
func (s *Service) unclaim(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) {
	s.takeBack(ctx, tenantID, commandID, sensorID, keepPin, true)
}

// unclaimPlatform is unclaim for a failure of the platform (the claimed rows
// could not be read back, stamped or delivered): the job is not charged a
// return to the queue.
//
// The take-back is free, but bounded: after maxFreeTakeBacks in a row without
// a successful hand-out of the job, it is failed with a reason (a job whose
// content never prepares must not cycle for ever). See takeBackBound.
func (s *Service) unclaimPlatform(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) {
	s.countedTakeBack(ctx, tenantID, commandID, sensorID, keepPin, false)
}

// unclaimUnattributed is unclaimPlatform for a failure that does not name the
// job (a database error, a policy read): the job fails at the bound only if
// the platform handed out another job since this job's count started. During
// an outage nothing is handed out, so nothing fails, however long it lasts.
func (s *Service) unclaimUnattributed(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) {
	s.countedTakeBack(ctx, tenantID, commandID, sensorID, keepPin, true)
}

func (s *Service) countedTakeBack(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin, needHandOut bool) {
	s.takeBack(ctx, tenantID, commandID, sensorID, keepPin, false)
	if !s.freeTakeBacks.add(tenantID, commandID, s.clock(), needHandOut) {
		return
	}
	cmd, err := s.repo.GetByTenantAndID(ctx, tenantID, commandID)
	if err != nil {
		s.logger.Warn("job taken back too often not read to fail it", "command_id", commandID.String(), "error", err)
		return
	}
	s.failAtClaim(ctx, cmd, truncateUTF8(fmt.Sprintf("the job could not be handed to a sensor after %d tries; "+
		"the platform could not prepare it", maxFreeTakeBacks), MaxFailErrorMessageBytes), scanrundom.FailureQueueError)
	s.freeTakeBacks.reset(tenantID, commandID)
}

// takeBackForError takes back a claimed job after a failure of the claim
// that came after the claim (read-back, stamping, delivery).
//
// A cause tied to the job itself (jobFault: its payload) counts towards the
// bound on free take-backs. Any other cause counts too, but fails the job only
// while the platform hands out other jobs (unclaimUnattributed): a real outage
// never fails a job, however long it lasts.
func (s *Service) takeBackForError(ctx context.Context, err error, tenantID, commandID shared.ID, sensorID string, keepPin bool) {
	var jf *jobFaultError
	if errors.As(err, &jf) {
		s.unclaimPlatform(ctx, tenantID, commandID, sensorID, keepPin)
		return
	}
	s.unclaimUnattributed(ctx, tenantID, commandID, sensorID, keepPin)
}

// unclaimPlatformWide is unclaimPlatform for a signer that does not answer:
// free and never counted towards the bound, however long it lasts.
func (s *Service) unclaimPlatformWide(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) {
	s.takeBack(ctx, tenantID, commandID, sensorID, keepPin, false)
}

func (s *Service) takeBack(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin, count bool) {
	if !count {
		if u, ok := s.repo.(PlatformUnclaimer); ok {
			uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if _, err := u.UnclaimForPlatform(uctx, tenantID, commandID, sensorID, keepPin); err != nil {
				s.logger.Error("unsigned claim not taken back; it waits for its lease to expire",
					"command_id", commandID.String(), "sensor_id", sensorID, "error", err)
			}
			return
		}
	}
	u, ok := s.repo.(Unclaimer)
	if !ok {
		return
	}
	// Not the request's context: a sensor that hangs up must not leave the
	// command claimed until its lease runs out.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := u.UnclaimForSensor(uctx, tenantID, commandID, sensorID, keepPin); err != nil {
		s.logger.Error("unsigned claim not taken back; it waits for its lease to expire",
			"command_id", commandID.String(), "sensor_id", sensorID, "error", err)
	}
}
