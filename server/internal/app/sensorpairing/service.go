// Package sensorpairing is interactive sensor pairing
// (docs/rfcs/RFC-052-sensor-pairing-and-authorization.md §4): a sensor that
// holds only the platform URL asks to pair with its own Ed25519 key, both
// sides show a short authentication string (SAS), and an administrator binds
// the key to the organization after comparing it, re-authenticating and
// ticking "the fingerprint matches". No secret is ever handled by a person.
package sensorpairing

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/sensorgrant"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

// Limits (RFC-052 §4.4).
const (
	// DefaultMaxOpen caps the open default-mode requests of one
	// organization, and separately those for no organization: requests
	// anyone can open for one organization (its join hint is public) never
	// stop another organization's sensors from pairing.
	DefaultMaxOpen = 100
	// ConfirmWindow is how long an approved pairing waits for the sensor.
	ConfirmWindow = 10 * time.Minute
	// PurgeAfter is how long finished rows are kept (the audit log keeps
	// the record for ever).
	PurgeAfter = 30 * 24 * time.Hour
	// PollSeconds is the poll interval the platform advises.
	PollSeconds = 3
	// LookupFailureLimit failed lookups per user per LookupFailureWindow
	// lock lookups for that user for the rest of the window.
	LookupFailureLimit  = 20
	LookupFailureWindow = time.Hour

	maxHostFact  = 128
	maxOrgHint   = 100
	maxNameLen   = 128
	sweepEvery   = time.Minute
	codeAttempts = 4
)

// Errors the handlers map. Every "not found" case is ErrNotFound, whatever
// the reason (uniform answers).
var (
	ErrNotFound            = sensordom.ErrPairingNotFound
	ErrCapacity            = sensordom.ErrPairingCapacity
	ErrInvalid             = errors.New("invalid pairing request")
	ErrFingerprintRequired = errors.New("the fingerprint must be confirmed")
	// ErrFingerprintMismatch: the approver picked a fingerprint the host
	// did not show. The request is closed (a coached approver gets one try)
	// and every administrator is told.
	ErrFingerprintMismatch = errors.New("the picked fingerprint is not the sensor's")
	// ErrReplaced: the sensor repeated its start, so the request the
	// approver looks at was closed and a newer one waits.
	ErrReplaced     = errors.New("the sensor started again; a newer request replaced this one")
	ErrLookupLocked = errors.New("too many failed lookups")
	// ErrOrganizationMismatch: the approval names another organization than
	// the session's (the approver switched organization after the review).
	ErrOrganizationMismatch = errors.New("the approval names another organization")
	// ErrRepairNotAcknowledged: the request re-pairs an existing sensor (or
	// does not) and the approval did not name the same sensor: a re-pair
	// replaces a working sensor's key, so the approver confirms which one.
	ErrRepairNotAcknowledged = errors.New("the approval does not name the sensor this request re-pairs")
	// ErrKeyRegistered: the key was already registered to a sensor (an
	// approval bound it, whatever happened next); a key never pairs twice.
	ErrKeyRegistered = errors.New("the sensor key is already registered")
	// ErrKeyBusy: another open request holds the key (a concurrent start,
	// or one started with an enrollment token).
	ErrKeyBusy = errors.New("the sensor key has another open pairing request")
	// ErrOrganizationRequired: a start without a code, token or
	// organization on an installation with several organizations. Such a
	// request could be claimed by any of them, so it is not opened: the
	// sensor names its organization (its join hint) or uses a code the
	// console made.
	ErrOrganizationRequired = errors.New("the sensor must name its organization to pair without a code")
	ErrStepUpRequired       = authapp.ErrStepUpRequired
	ErrStepUpFailed         = authapp.ErrStepUpFailed
)

// StepUpVerifier re-authenticates the approving user (auth.AuthService).
type StepUpVerifier interface {
	// VerifySessionStepUp checks the proof and, for a code or password,
	// opens the session's step-up window (auth.StepUpWindow) like a
	// step-up of its own: what the approver sets up next on the new sensor
	// does not ask again. opened reports that it did.
	VerifySessionStepUp(ctx context.Context, userID, sessionID, tenantID string, proof authapp.StepUpProof) (opened bool, err error)
	StepUpMethodFor(ctx context.Context, userID, tenantID string) (authapp.StepUpMethod, error)
}

// TenantDirectory reads an organization's name for the approval screen.
type TenantDirectory interface {
	GetByID(ctx context.Context, id shared.ID) (*tenantdom.Tenant, error)
}

// OrganizationResolver binds a codeless pairing request to the
// organization it is for: the one its join hint names, or the
// installation's only organization. Without it no codeless request is
// bound to an organization, so none can be looked up by its code.
type OrganizationResolver interface {
	// OrganizationIDBySlug returns the organization with this slug; false
	// when there is none.
	OrganizationIDBySlug(ctx context.Context, slug string) (shared.ID, bool, error)
	// SoleOrganizationID returns the installation's organization when it
	// has exactly one; false otherwise.
	SoleOrganizationID(ctx context.Context) (shared.ID, bool, error)
}

// AdminDirectory lists a tenant's active owners and administrators.
type AdminDirectory interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// InAppNotifier sends one in-app notification.
type InAppNotifier interface {
	Notify(ctx context.Context, p notificationdom.NotificationParams) error
}

// CommandReleaser takes back the commands a sensor holds under a lease
// (command.HolderReleaser): a re-pair withdraws the key they were claimed
// with.
type CommandReleaser interface {
	ReleaseHeldBySensor(ctx context.Context, tenantID, sensorID shared.ID, requeueMessage, failMessage string) ([]commanddom.ReleasedCommand, error)
}

// EventRecorder writes sensor timeline events.
type EventRecorder interface {
	RecordEvents(ctx context.Context, events []sensordom.Event)
}

// SensorLookup confirms that a re-pair target is a sensor of the tenant.
type SensorLookup interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error)
}

// ApprovalHook runs inside the approval transaction (the grant, RFC-052
// §5); ValidProfile says whether a profile may be chosen for a new sensor.
type ApprovalHook interface {
	ValidProfile(profile string) bool
	DefaultProfileFor(t sensordom.SensorType) string
	OnApproved(tenantID shared.ID, profile string, zones []shared.ID, approvedBy shared.ID, trusted bool) func(ctx context.Context, tx *sql.Tx, sensorID shared.ID, repair bool) error
	// AuthorizeTrust decides, before anything is written, whether the
	// approver may create the sensor Trusted (sensors:grant:widen and the
	// widening approver); TrustedAtApproval audits it after the commit.
	AuthorizeTrust(ctx context.Context, actor sensorgrant.Actor) error
	TrustedAtApproval(ctx context.Context, actor sensorgrant.Actor, sensorID shared.ID)
}

// Actor is the authenticated user acting on the user plane.
type Actor struct {
	TenantID  shared.ID
	UserID    shared.ID
	SessionID string
	Email     string
	IP        string
	UserAgent string
	// CanWiden (sensors:grant:widen) and CanWriteZones (sensors:zones:write)
	// are resolved by the handler from the session's permissions.
	CanWiden      bool
	CanWriteZones bool
}

// Service runs pairing.
type Service struct {
	repo     sensordom.PairingRepository
	sensors  SensorLookup
	events   EventRecorder
	audit    *auditapp.AuditService
	stepUp   StepUpVerifier
	admins   AdminDirectory
	notifier InAppNotifier
	hook     ApprovalHook
	zones    ZoneStore
	releaser CommandReleaser
	log      *logger.Logger
	// jobRoot reads the job-signing root the views carry (nil: none).
	jobRoot func(ctx context.Context) string
	// contentKeys are the content-signing keys an approved identity
	// carries (nil: none).
	contentKeys ContentKeySource
	// signedJobs is the hello's signed_jobs block the grant states (nil:
	// the platform does not sign jobs); tlsAnchors the SPKI fingerprints
	// of the root CAs of the platform's TLS certificate (nil: unknown).
	signedJobs func(ctx context.Context) *protov2.SignedJobs
	tlsAnchors func() []string

	adminAudit AdminAuditWriter
	// tokens stores organization enrollment tokens (nil: none).
	tokens sensordom.EnrollmentTokenRepository
	// tenants names the organization an approval binds to (nil: id only).
	tenants TenantDirectory
	// orgs binds codeless requests to their organization (nil: none is
	// bound, so none can be claimed by its code).
	orgs       OrganizationResolver
	minVersion func(product string) string

	platformKey ed25519.PrivateKey
	codeKey     []byte
	// verifyURL is the console origin the sensor prints with its code
	// ("" prints no link).
	verifyURL string
	maxOpen   int
	now       func() time.Time

	sweepMu   sync.Mutex
	lastSweep time.Time

	lookupMu       sync.Mutex
	lookupFailures map[shared.ID][]time.Time

	refused refusedStarts
}

// NewService builds the pairing service. secret derives the platform
// pairing key (APP_ENCRYPTION_KEY); codePepper keys the code hashes (the
// sensor-key pepper).
func NewService(repo sensordom.PairingRepository, sensors SensorLookup, secret, codePepper string, log *logger.Logger) (*Service, error) {
	key, err := DerivePlatformKey(secret)
	if err != nil {
		return nil, err
	}
	if codePepper == "" {
		return nil, fmt.Errorf("%w: pairing needs a code pepper", shared.ErrValidation)
	}
	return &Service{repo: repo, sensors: sensors, log: log.With("service", "sensor-pairing"),
		platformKey: key, codeKey: []byte(codePepper), maxOpen: DefaultMaxOpen, now: time.Now,
		lookupFailures: map[shared.ID][]time.Time{}}, nil
}

// SetAudit, SetStepUp, SetNotifications, SetEvents, SetApprovalHook wire the
// collaborators. Without a step-up verifier every approval is refused.
func (s *Service) SetAudit(a *auditapp.AuditService) { s.audit = a }
func (s *Service) SetStepUp(v StepUpVerifier)        { s.stepUp = v }
func (s *Service) SetNotifications(d AdminDirectory, n InAppNotifier) {
	s.admins, s.notifier = d, n
}
func (s *Service) SetEvents(e EventRecorder)      { s.events = e }
func (s *Service) SetApprovalHook(h ApprovalHook) { s.hook = h }
func (s *Service) SetMaxOpen(n int)               { s.maxOpen = n }
func (s *Service) SetTenants(t TenantDirectory)   { s.tenants = t }

// SetOrganizations wires the organization a codeless request is for.
func (s *Service) SetOrganizations(o OrganizationResolver) { s.orgs = o }
func (s *Service) SetClock(now func() time.Time)           { s.now = now }

// SetCommandReleaser releases a re-paired sensor's leased commands.
func (s *Service) SetCommandReleaser(r CommandReleaser) { s.releaser = r }

// SetVerificationURL sets the console origin (APP_URL) a sensor prints as
// the page to approve it on. An origin that is not absolute http(s) is
// ignored, so a sensor never prints a link a person cannot open.
func (s *Service) SetVerificationURL(origin string) {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if !strings.HasPrefix(origin, "https://") && !strings.HasPrefix(origin, "http://") {
		return
	}
	s.verifyURL = origin
}
func (s *Service) PlatformPublicKey() ed25519.PublicKey {
	pub, _ := s.platformKey.Public().(ed25519.PublicKey)
	return pub
}

// DerivePlatformKey derives the platform pairing key from the
// installation's secret (HKDF-SHA256, info
// "openctem/sensor-pairing/platform-key/v1").
func DerivePlatformKey(secret string) (ed25519.PrivateKey, error) {
	if len(secret) < 16 {
		return nil, fmt.Errorf("%w: pairing needs the installation encryption key", shared.ErrValidation)
	}
	seed, err := hkdf.Key(sha256.New, []byte(secret), nil, "openctem/sensor-pairing/platform-key/v1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// codeHash is the keyed hash a code is stored and looked up under.
func (s *Service) codeHash(code string) string {
	m := hmac.New(sha256.New, s.codeKey)
	m.Write([]byte("openctem/sensor-pairing/code/v1\x00"))
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

// ---------------------------------------------------------------------------
// Sensor plane
// ---------------------------------------------------------------------------

// StartInput is a verified start request: the handler already checked the
// request signature against PublicKey.
type StartInput struct {
	Request   pairing.StartRequest
	PublicKey ed25519.PublicKey
	SourceIP  net.IP
}

// Start records a pairing request and returns the platform's answer. A
// reverse-mode code that matches nothing gets the same answer as one that
// does; the request then never becomes approvable and expires.
func (s *Service) Start(ctx context.Context, in StartInput) (*pairing.StartResponse, error) {
	s.sweep(ctx)
	req := in.Request
	if req.Protocol != pairing.Version || len(in.PublicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalid
	}
	commitment, err := pairing.DecodeFixed(req.Commitment, sha256.Size)
	if err != nil {
		return nil, ErrInvalid
	}
	// An instance enrollment token enrolls a new shared sensor: never with
	// an expectation code or a re-pair.
	if req.EnrollmentToken != "" && (req.Code != "" || req.SensorID != "") {
		return nil, ErrInvalid
	}
	if req.EnrollmentScope != "" && (req.EnrollmentScope != pairing.EnrollmentScopeOrganization || req.EnrollmentToken == "") {
		return nil, ErrInvalid
	}
	var repair *shared.ID
	if req.SensorID != "" {
		id, err := shared.IDFromString(req.SensorID)
		if err != nil {
			return nil, ErrInvalid
		}
		repair = &id
	}
	var code string
	if req.Code != "" {
		if code, err = pairing.NormalizeCode(req.Code); err != nil {
			return nil, ErrInvalid
		}
	}
	org := strings.TrimSpace(req.Organization)
	if org != "" && (len(org) > maxOrgHint || req.EnrollmentToken != "") {
		return nil, ErrInvalid
	}
	now := s.now()
	nonce, err := pairing.NewNonce()
	if err != nil {
		return nil, err
	}
	p := &sensordom.Pairing{
		ID: shared.NewID(), Mode: sensordom.PairingForward, Status: sensordom.PairingPending,
		PublicKey: in.PublicKey, Thumbprint: sensorsig.Thumbprint(in.PublicKey), Commitment: commitment,
		PlatformNonce: nonce, HostFacts: sanitizeHostFacts(req.Host), SourceIP: in.SourceIP,
		RepairSensorID: repair, CreatedAt: now, ExpiresAt: now.Add(pairing.TTL).Truncate(time.Second),
	}
	if req.EnrollmentToken == "" {
		if err := s.releaseKey(ctx, p, code, now); err != nil {
			return nil, err
		}
	}
	userCode := ""
	switch {
	case req.EnrollmentToken != "":
		// The sensor says which kind of token it holds; a token is never
		// used as the other kind (an operator who configured a shared
		// sensor never gets an organization sensor, and the reverse).
		if req.EnrollmentScope == pairing.EnrollmentScopeOrganization {
			if err := s.startEnrollment(ctx, req.EnrollmentToken, p); err != nil {
				return nil, err
			}
		} else if err := s.startInstance(ctx, req.EnrollmentToken, p); err != nil {
			return nil, err
		}
	case code != "":
		if p.RepairSensorID != nil {
			// A code decides what it pairs: the console sets a re-pair
			// target on the code it creates; a sensor never turns an
			// ordinary code into a re-pair of another sensor.
			s.log.Warn("sensor pairing: a start with a code named a sensor to re-pair; ignored",
				metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint))
			p.RepairSensorID = nil
		}
		if userCode, err = s.startWithCode(ctx, p, code, org, now); err != nil {
			return nil, err
		}
	default:
		if err := s.bindOrganization(ctx, p, org, nil, true); err != nil {
			return nil, err
		}
		if userCode, err = s.createWithCode(ctx, p); err != nil {
			return nil, keyConflict(err)
		}
	}
	pub := s.PlatformPublicKey()
	sig := ed25519.Sign(s.platformKey, pairing.PlatformTranscript(p.ID.String(), p.PublicKey, commitment, pub, nonce, p.ExpiresAt))
	resp := &pairing.StartResponse{
		PairingID: p.ID.String(), PlatformKey: pairing.Encode(pub), PlatformNonce: pairing.Encode(nonce),
		PlatformSignature: pairing.Encode(sig), ExpiresAt: p.ExpiresAt, PollSeconds: PollSeconds,
	}
	if userCode != "" {
		resp.UserCode = pairing.FormatCode(userCode)
		if s.verifyURL != "" {
			resp.VerificationURI = s.verifyURL + "/activate"
			resp.VerificationURIComplete = resp.VerificationURI + "?code=" + resp.UserCode
		}
	}
	return resp, nil
}

// startWithCode opens a request for a start that carries a code. A code
// belongs to the organization that made it and pairs one sensor, once,
// before it expires: the start attaches to that organization's open
// expectation (one atomic compare-and-set on the row: open, unexpired, no
// other key), so the console command, the sensor's output and the approval
// link show one code. Any other code (expired, used, canceled, held by
// another key, or never made) is never used: it would otherwise turn into a
// code with no organization that any organization could look up, and
// install snippets keep codes long after they are spent. The request opens
// under a new code instead, printed only on the host (the codeless flow),
// and the organization that made the code, if any, gets an audit record.
// The code is looked up by its keyed hash, never compared in the clear.
func (s *Service) startWithCode(ctx context.Context, p *sensordom.Pairing, code, org string, now time.Time) (string, error) {
	hash := s.codeHash(code)
	ok, err := s.repo.AttachToExpectationUnscoped(ctx, hash, p, now)
	if err != nil {
		return "", err
	}
	if ok {
		return code, nil
	}
	// The console that made the code learns why no sensor arrived: another
	// key holds it, or this key holds another request.
	s.RecordRefusal(ctx, Refusal{Code: code, PublicKey: p.PublicKey, SourceIP: p.SourceIP, Reason: sensordom.RefusalCodeTaken})
	if err := s.repo.ExpireStaleCodeUnscoped(ctx, hash, now); err != nil {
		return "", err
	}
	// The new request is for the organization that made the code, unless
	// the sensor names one itself.
	var owner *shared.ID
	if _, tid, found, err := s.repo.CodeOwnerUnscoped(ctx, hash); err == nil && found {
		owner = &tid
	}
	// A code no organization made never refuses the start: the answer is
	// the same as for an open code, so a start never tells whether a
	// guessed code exists. Its new request is then for no organization.
	if err := s.bindOrganization(ctx, p, org, owner, false); err != nil {
		return "", err
	}
	fresh, err := s.createWithCode(ctx, p)
	if err != nil {
		return "", keyConflict(err)
	}
	s.auditCodeRefused(ctx, p, hash)
	return fresh, nil
}

// bindOrganization decides which organization a new codeless request is
// for (p.OrgHintTenantID), and enforces that organization's open-request
// cap. In order: the organization the sensor named (a name the
// installation does not have binds to none, with the same answer, so a
// start never tells whether an organization exists), else codeOwner (the
// organization whose stale code the sensor started with), else the
// installation's only organization. A request bound to no organization is
// claimable only to re-pair a sensor (its target binds it); otherwise, with
// several organizations, the start is refused (ErrOrganizationRequired)
// when refuseUnbound is set, and opened for no organization (nobody can
// claim it) when it is not.
func (s *Service) bindOrganization(ctx context.Context, p *sensordom.Pairing, org string, codeOwner *shared.ID, refuseUnbound bool) error {
	p.OrgHintTenantID = nil
	switch {
	case org != "":
		if s.orgs != nil {
			id, found, err := s.orgs.OrganizationIDBySlug(ctx, org)
			if err != nil {
				return err
			}
			if found {
				p.OrgHintTenantID = &id
			}
		}
		if p.OrgHintTenantID == nil {
			s.log.Info("sensor pairing: a start named an organization the installation does not have; its code matches no organization",
				metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint), "source_ip", ipString(p))
		}
	case codeOwner != nil:
		p.OrgHintTenantID = codeOwner
	case p.RepairSensorID != nil:
		// Bound by the sensor it re-pairs: only that sensor's organization
		// finds it.
	default:
		if s.orgs != nil {
			id, found, err := s.orgs.SoleOrganizationID(ctx)
			if err != nil {
				return err
			}
			if found {
				p.OrgHintTenantID = &id
			}
		}
		if p.OrgHintTenantID == nil && refuseUnbound {
			return ErrOrganizationRequired
		}
	}
	open, err := s.repo.CountOpenUnscoped(ctx, p.OrgHintTenantID, s.now())
	if err != nil {
		return err
	}
	if open >= s.maxOpen {
		org := "none"
		if p.OrgHintTenantID != nil {
			org = p.OrgHintTenantID.String()
		}
		s.log.Warn("sensor pairing: open-request cap reached", "open", open, "organization", org)
		return ErrCapacity
	}
	return nil
}

// auditCodeRefused tells the organization that made a code that a sensor
// started with it after it stopped pairing. Best effort: a failure is
// logged. A code no organization made writes nothing (there is nobody to
// tell, and a guess must not reach any organization's log).
func (s *Service) auditCodeRefused(ctx context.Context, p *sensordom.Pairing, hash string) {
	expID, tenantID, found, err := s.repo.CodeOwnerUnscoped(ctx, hash)
	if err != nil {
		s.log.Warn("sensor pairing: read the owner of a refused code", "error", logger.SanitizeError(err))
		return
	}
	if !found {
		s.log.Info("sensor pairing: a start carried a code no organization made; paired under a new code",
			metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint), "source_ip", ipString(p))
		return
	}
	s.logAudit(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: actorSensor, ActorIP: ipString(p)},
		auditapp.NewFailureEvent(auditdom.ActionSensorPairingCodeRefused, auditdom.ResourceTypeSensor, expID.String(), nil).
			WithMessage("A sensor started pairing with a pairing code of this organization that no longer pairs (expired, used, canceled or held by another sensor); the code was not used").
			WithSeverity(auditdom.SeverityMedium).
			WithMetadata(metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint)).
			WithMetadata("source_ip", ipString(p)).
			WithMetadata("new_pairing_id", p.ID.String()))
}

// releaseKey lets a key that was never approved start again: a sensor
// stopped before its request was approved, or restarted with a new code,
// keeps the key it generated. The key's open requests that nobody approved
// are closed (and audited for their organization); a key that was ever
// registered to a sensor is refused, so an approved key never moves to
// another code, sensor or organization. Only the holder of the private key
// reaches this (the handler verified the request signature with it), so
// nobody can close another sensor's request.
func (s *Service) releaseKey(ctx context.Context, p *sensordom.Pairing, code string, now time.Time) error {
	registered, err := s.repo.KeyRegisteredUnscoped(ctx, p.Thumbprint)
	if err != nil {
		return err
	}
	if registered {
		s.log.Info("sensor pairing refused: key already registered",
			metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint), "source_ip", ipString(p))
		return ErrKeyRegistered
	}
	keep := ""
	if code != "" {
		keep = s.codeHash(code)
	}
	closed, err := s.repo.SupersedeForKeyUnscoped(ctx, p.Thumbprint, keep, now)
	if err != nil {
		return err
	}
	for _, old := range closed {
		s.log.Info("sensor pairing superseded by a new start of the same key", "pairing_id", old.ID.String(),
			"new_pairing_id", p.ID.String(), metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint))
		if old.TenantID == nil {
			continue // a default-mode request nobody claimed: no organization to tell
		}
		s.auditSuperseded(ctx, *old.TenantID, old.ID, p)
	}
	return nil
}

// auditSuperseded records that p closed the open request old of the same
// key.
func (s *Service) auditSuperseded(ctx context.Context, tenantID, old shared.ID, p *sensordom.Pairing) {
	s.logAudit(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: actorSensor, ActorIP: ipString(p)},
		auditapp.NewSuccessEvent(auditdom.ActionSensorPairingSuperseded, auditdom.ResourceTypeSensor, old.String()).
			WithMessage("A sensor started pairing again with the same key; its earlier request, never approved, was closed").
			WithSeverity(auditdom.SeverityLow).
			WithMetadata(metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint)).
			WithMetadata("source_ip", ipString(p)).
			WithMetadata("new_pairing_id", p.ID.String()))
}

// keyConflict maps the key's uniqueness conflict (another open request won
// a race for it) to ErrKeyBusy; a code collision never reaches here.
func keyConflict(err error) error {
	if errors.Is(err, shared.ErrConflict) {
		return ErrKeyBusy
	}
	return err
}

// createWithCode inserts a default-mode request under a fresh code,
// retrying on the (rare) collision with another open code.
func (s *Service) createWithCode(ctx context.Context, p *sensordom.Pairing) (string, error) {
	var lastErr error
	for range codeAttempts {
		code, err := pairing.NewCode()
		if err != nil {
			return "", err
		}
		p.CodeHash = s.codeHash(code)
		if err := s.repo.CreateForward(ctx, p); err != nil {
			if errors.Is(err, shared.ErrConflict) {
				lastErr = err
				continue
			}
			return "", err
		}
		return code, nil
	}
	return "", lastErr
}

// Reveal opens the sensor's commitment and fixes the SAS.
func (s *Service) Reveal(ctx context.Context, id shared.ID, thumbprint string, req pairing.RevealRequest) error {
	p, err := s.repo.GetForKeyUnscoped(ctx, id, thumbprint)
	if err != nil {
		return ErrNotFound
	}
	nonce, err := pairing.DecodeFixed(req.SensorNonce, pairing.NonceSize)
	if err != nil {
		return ErrInvalid
	}
	now := s.now()
	if (p.IsInstance() || p.IsEnrollment()) && p.Status == sensordom.PairingApproved && hmac.Equal(p.SensorNonce, nonce) {
		return nil // a retried reveal of a request the token already approved
	}
	if p.Status != sensordom.PairingPending || !now.Before(p.ExpiresAt) {
		if s.tokenRevoked(ctx, p) {
			return ErrEnrollmentRefused // the revocation closed the request
		}
		return ErrNotFound
	}
	if p.Revealed() {
		if !hmac.Equal(p.SensorNonce, nonce) {
			return ErrNotFound
		}
		// A retried reveal (approving a token-bound request again is a
		// no-op once it is approved).
	} else {
		if err := pairing.CheckCommitment(p.Commitment, nonce); err != nil {
			return ErrInvalid
		}
		sas := pairing.ComputeSAS(p.PublicKey, s.PlatformPublicKey(), nonce, p.PlatformNonce).String()
		ok, err := s.repo.RevealUnscoped(ctx, id, thumbprint, nonce, sas, now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		p.SensorNonce, p.SAS = nonce, sas
	}
	if p.IsInstance() {
		// The token was the administrator's approval.
		return s.approveInstance(ctx, p)
	}
	if p.IsEnrollment() {
		return s.approveEnrollment(ctx, p)
	}
	return nil
}

// tokenRevoked reports whether the organization token p was started with is
// revoked.
func (s *Service) tokenRevoked(ctx context.Context, p *sensordom.Pairing) bool {
	if !p.IsEnrollment() || s.tokens == nil {
		return false
	}
	t, err := s.tokens.GetEnrollmentTokenUnscoped(ctx, *p.EnrollmentTokenID)
	return err == nil && t.RevokedAt != nil
}

// Status is the sensor's poll.
func (s *Service) Status(ctx context.Context, id shared.ID, thumbprint string) (*pairing.StatusResponse, error) {
	p, err := s.repo.GetForKeyUnscoped(ctx, id, thumbprint)
	if err != nil {
		return nil, ErrNotFound
	}
	now := s.now()
	out := &pairing.StatusResponse{Status: string(p.Status), ExpiresAt: p.ExpiresAt, PollSeconds: PollSeconds}
	switch p.Status {
	case sensordom.PairingPending, sensordom.PairingApproved:
		if !now.Before(p.ExpiresAt) {
			out.Status = pairing.StatusExpired
			return out, nil
		}
	case sensordom.PairingExpecting:
		out.Status = pairing.StatusPending
	}
	if (p.Status == sensordom.PairingApproved || p.Status == sensordom.PairingCompleted) && bound(p) {
		ident := &pairing.Identity{SensorID: p.SensorID.String(), TenantID: tenantString(p), Name: p.RequestedName,
			KeyID: p.Thumbprint, Repair: p.RepairSensorID != nil}
		if p.IsInstance() {
			ident.Scope = pairing.ScopeInstance
		}
		ident.ContentSigning = s.contentSigning(p)
		if p.ApprovedAt != nil {
			ident.ApprovedAt = *p.ApprovedAt
		}
		out.Identity = ident
		out.Grant = s.grant(ctx, p, ident)
	}
	return out, nil
}

// grant signs, with the pairing key of the start answer, everything the
// sensor pins: the identity with its content keys, the job signer's keys
// and key set, and the TLS root CAs. It is bound to this request, the
// sensor's key and the nonce it revealed, so someone in the middle of the
// first pairing, who could relay the start untouched, can neither change
// what the sensor pins nor replay it to another sensor (research 452 N3).
// nil when it cannot be made: a sensor then refuses to pair.
func (s *Service) grant(ctx context.Context, p *sensordom.Pairing, ident *pairing.Identity) *pairing.SignedGrant {
	if !p.Revealed() {
		return nil
	}
	g := &pairing.Grant{PairingID: p.ID.String(), SensorKey: pairing.Encode(p.PublicKey),
		SensorNonce: pairing.Encode(p.SensorNonce), Identity: *ident}
	if s.signedJobs != nil {
		if sj := s.signedJobs(ctx); sj != nil {
			g.SignedJobs = &pairing.JobSigning{PayloadType: sj.PayloadType, KeySet: sj.KeySet, Keys: make([]pairing.JobKey, 0, len(sj.Keys))}
			for _, k := range sj.Keys {
				g.SignedJobs.Keys = append(g.SignedJobs.Keys, pairing.JobKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey})
			}
		}
	}
	if s.tlsAnchors != nil {
		g.TLSAnchors = s.tlsAnchors()
	}
	sg, err := pairing.SignGrant(s.platformKey, g)
	if err != nil {
		s.log.Error("pairing grant not signed; the sensor will refuse to pair", "pairing_id", p.ID.String(), "error", err)
		return nil
	}
	return sg
}

// Confirm checks the sensor's signed statement over its identity and
// activates the key.
func (s *Service) Confirm(ctx context.Context, id shared.ID, thumbprint string, req pairing.ConfirmRequest) (*pairing.StatusResponse, error) {
	p, err := s.repo.GetForKeyUnscoped(ctx, id, thumbprint)
	if err != nil || !bound(p) {
		return nil, ErrNotFound
	}
	sig, err := pairing.DecodeFixed(req.Signature, ed25519.SignatureSize)
	if err != nil || req.SensorID != p.SensorID.String() || req.KeyID != thumbprint {
		return nil, ErrInvalid
	}
	msg := pairing.ConfirmTranscript(id.String(), p.SensorID.String(), tenantString(p), thumbprint)
	if !ed25519.Verify(ed25519.PublicKey(p.PublicKey), msg, sig) {
		return nil, ErrInvalid
	}
	wasDone := p.Status == sensordom.PairingCompleted
	done, err := s.repo.ConfirmUnscoped(ctx, id, thumbprint, s.now())
	if err != nil {
		return nil, ErrNotFound
	}
	if !wasDone {
		s.onCompleted(ctx, done)
	}
	return s.Status(ctx, id, thumbprint)
}

// bound reports whether an approved request names its sensor and owner: a
// tenant, or none for a shared sensor enrolled with an instance token.
func bound(p *sensordom.Pairing) bool {
	return p.SensorID != nil && (p.TenantID != nil) != p.IsInstance()
}

// tenantString is the tenant of the identity ("" for a shared sensor).
func tenantString(p *sensordom.Pairing) string {
	if p.TenantID == nil {
		return ""
	}
	return p.TenantID.String()
}

func (s *Service) onCompleted(ctx context.Context, p *sensordom.Pairing) {
	details := map[string]any{metaKeyFingerprint: pairing.KeyFingerprint(p.Thumbprint), "sas": p.SAS, metaPairingID: p.ID.String()}
	if p.SourceIP != nil {
		details["source_ip"] = p.SourceIP.String()
	}
	if p.IsInstance() {
		// A shared sensor has no tenant timeline or tenant audit log.
		s.writeAdminAudit(ctx, nil, actorSensor, admin.AuditActionSharedSensorConfirmed, admin.ResourceTypeSensor,
			p.SensorID, p.RequestedName, ipString(p), "", details)
		return
	}
	if s.events != nil {
		s.events.RecordEvents(ctx, []sensordom.Event{sensordom.NewEvent(*p.TenantID, *p.SensorID, sensordom.EventPairingCompleted, s.now(),
			"The sensor confirmed its pairing; key "+pairing.KeyFingerprint(p.Thumbprint)+" is active", details)})
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionSensorPairingCompleted, auditdom.ResourceTypeSensor, p.SensorID.String()).
		WithResourceName(p.RequestedName).
		WithMessage("Sensor confirmed its pairing; key " + pairing.KeyFingerprint(p.Thumbprint) + " is active").
		WithSeverity(auditdom.SeverityMedium)
	for k, v := range details {
		ev = ev.WithMetadata(k, v)
	}
	s.logAudit(ctx, auditapp.AuditContext{TenantID: p.TenantID.String(), ActorEmail: "sensor"}, ev)
}

// ---------------------------------------------------------------------------
// User plane
// ---------------------------------------------------------------------------

// View is what an administrator sees of a pairing request.
type View struct {
	ID             string                     `json:"id"`
	Mode           string                     `json:"mode"`
	Status         string                     `json:"status"`
	SAS            string                     `json:"sas,omitempty"`
	KeyFingerprint string                     `json:"key_fingerprint,omitempty"`
	HostFacts      sensordom.PairingHostFacts `json:"host_facts"`
	SourceIP       string                     `json:"source_ip,omitempty"`
	// SourceNetwork classifies SourceIP: "private" (a private, loopback or
	// link-local address: an internal network, or a proxy that hid the
	// sensor's address) or "public".
	SourceNetwork string `json:"source_network,omitempty"`
	// SourceProvider is the edge or hosting provider SourceIP belongs to,
	// when the address classifier knows it.
	SourceProvider string `json:"source_provider,omitempty"`
	// ApproverIP is the address the viewer's own request came from, shown
	// next to SourceIP.
	ApproverIP string `json:"approver_ip,omitempty"`
	// OrganizationID and OrganizationName are the organization an approval
	// binds the sensor to: the session's. The approval must name the same
	// id, so a switch of organization after the review is refused.
	OrganizationID   string `json:"organization_id"`
	OrganizationName string `json:"organization_name,omitempty"`
	// LastRefusal is the last refused attempt of a sensor on this code
	// (an open expectation of the organization): why no sensor arrived.
	LastRefusal    *RefusalView `json:"last_refusal,omitempty"`
	RepairSensorID string       `json:"repair_sensor_id,omitempty"`
	RepairSensor   string       `json:"repair_sensor_name,omitempty"`
	// RepairReason is why the console started the re-pair ("lost_identity",
	// "host_moved", "key_compromised", "install_method").
	RepairReason string `json:"repair_reason,omitempty"`
	// RepairBefore is what the platform knew of the sensor being re-paired,
	// for the before/now comparison with HostFacts and SourceIP.
	RepairBefore *RepairBefore `json:"repair_before,omitempty"`
	SensorID     string        `json:"sensor_id,omitempty"`
	Code         string        `json:"code,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	ExpiresAt    time.Time     `json:"expires_at"`
	// StepUp is what the viewer must present to approve ("totp",
	// "password" or "fresh_sign_in").
	StepUp string `json:"step_up,omitempty"`
	// JobSigningRoot is the id of the offline root that signs the job
	// signer's key set ("" without one). The pairing command passes it as
	// SENSOR_JOB_SIGNING_ROOT, so the sensor checks the key set the
	// platform serves against a root it got from the administrator.
	JobSigningRoot string `json:"job_signing_root,omitempty"`
	// FingerprintChoices are three fingerprints, one of them the SAS: the
	// approver picks the one the host shows, and the approval sends it.
	FingerprintChoices []string `json:"fingerprint_choices,omitempty"`
	// TrustEligible: an approval may make this sensor Trusted for active
	// scanning (a request that attached to this organization's console
	// code; never a sensor-started code, a token or a re-pair). The profile
	// and the approver's permission are checked at approval.
	TrustEligible bool `json:"trust_eligible"`
	// MinSensorVersion is the oldest release of this sensor product the
	// platform supports, set only when the host runs an older one: the
	// approver copies a new install command instead of approving it.
	MinSensorVersion string `json:"min_sensor_version,omitempty"`
}

// RepairBefore is the sensor being re-paired as the platform last saw it.
type RepairBefore struct {
	Hostname   string     `json:"hostname,omitempty"`
	IPAddress  string     `json:"ip_address,omitempty"`
	OS         string     `json:"os,omitempty"`
	Arch       string     `json:"arch,omitempty"`
	Version    string     `json:"version,omitempty"`
	Status     string     `json:"status,omitempty"`
	AuthKind   string     `json:"auth_kind,omitempty"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

func repairBefore(sen *sensordom.Sensor) *RepairBefore {
	b := &RepairBefore{Hostname: sen.Hostname, OS: sen.Reported.OS, Arch: sen.Reported.Arch, Version: sen.Version,
		Status: string(sen.Status), AuthKind: string(sen.AuthKind), LastSeenAt: sen.LastSeenAt}
	if sen.IPAddress != nil {
		b.IPAddress = sen.IPAddress.String()
	}
	return b
}

// RefusalView is a refused attempt as the console shows it.
type RefusalView struct {
	// Reason: clock_skew, rate_limited, code_taken, key_busy or key_registered.
	Reason             string    `json:"reason"`
	At                 time.Time `json:"at"`
	KeyFingerprint     string    `json:"key_fingerprint,omitempty"`
	SourceIP           string    `json:"source_ip,omitempty"`
	ClockOffsetSeconds *int64    `json:"clock_offset_seconds,omitempty"`
	RetryAfterSeconds  *int64    `json:"retry_after_seconds,omitempty"`
}

func refusalView(r *sensordom.PairingRefusal) *RefusalView {
	v := &RefusalView{Reason: r.Reason, At: r.At}
	v.KeyFingerprint, _ = r.Details[metaKeyFingerprint].(string)
	v.SourceIP, _ = r.Details["source_ip"].(string)
	if f, ok := r.Details["clock_offset_seconds"].(float64); ok {
		n := int64(f)
		v.ClockOffsetSeconds = &n
	}
	if f, ok := r.Details["retry_after_seconds"].(float64); ok {
		n := int64(f)
		v.RetryAfterSeconds = &n
	}
	return v
}

// ContentKeySource gives the content-signing public keys the platform signs
// packs with (contentpack.Signer).
type ContentKeySource interface {
	PlatformPublicKey() (ed25519.PublicKey, string, error)
	PublicKey(tenantID string) (ed25519.PublicKey, string, error)
}

// SetContentKeys makes an approved identity carry the content-signing keys
// the sensor pins: the platform key, and for an organization sensor its
// organization's key. A shared sensor never gets a tenant key.
func (s *Service) SetContentKeys(k ContentKeySource) { s.contentKeys = k }

// contentSigning is the keys an identity carries, nil without a source or on
// a key error (the sensor then pins none and fetches no content).
func (s *Service) contentSigning(p *sensordom.Pairing) *pairing.ContentSigning {
	if s.contentKeys == nil {
		return nil
	}
	conv := func(pub ed25519.PublicKey) pairing.ContentKey {
		k := jobsign.NewPublicKey(pub)
		return pairing.ContentKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey}
	}
	pub, _, err := s.contentKeys.PlatformPublicKey()
	if err != nil {
		s.log.Warn("content signing key not available for a pairing identity", "error", err)
		return nil
	}
	out := &pairing.ContentSigning{Platform: []pairing.ContentKey{conv(pub)}}
	if p.TenantID != nil && !p.IsInstance() {
		tpub, _, err := s.contentKeys.PublicKey(p.TenantID.String())
		if err != nil {
			s.log.Warn("tenant content signing key not available for a pairing identity", "error", err)
			return nil
		}
		out.Tenant = []pairing.ContentKey{conv(tpub)}
	}
	return out
}

// SetSignedJobs sets where the signed grant reads the job signer's keys and
// key set from: the same block the hello serves (signerclient.Client.Hello).
// Unset: the grant states no job signer.
func (s *Service) SetSignedJobs(f func(ctx context.Context) *protov2.SignedJobs) { s.signedJobs = f }

// SetTLSAnchors sets where the signed grant reads the root CAs of the
// platform's TLS certificate from ("sha256:<hex>" of each root's
// SubjectPublicKeyInfo; PLATFORM_CA_CERT_FILE). Unset or empty: the grant
// names none and a sensor pins the anchor it verified.
func (s *Service) SetTLSAnchors(f func() []string) { s.tlsAnchors = f }

// SetMinSensorVersion sets where the views read the oldest supported
// release of a sensor product from ("": no minimum). Optional.
func (s *Service) SetMinSensorVersion(f func(product string) string) { s.minVersion = f }

// SetJobSigningRoot sets where the views read the job-signing root from
// (signerclient.Client.RootKeyID). Optional.
func (s *Service) SetJobSigningRoot(f func(ctx context.Context) string) { s.jobRoot = f }

func (s *Service) view(ctx context.Context, actor Actor, p *sensordom.Pairing) *View {
	v := &View{ID: p.ID.String(), Mode: string(p.Mode), Status: string(p.Status), SAS: p.SAS,
		HostFacts: p.HostFacts, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt,
		ApproverIP: actor.IP, OrganizationID: actor.TenantID.String()}
	if p.Thumbprint != "" {
		v.KeyFingerprint = pairing.KeyFingerprint(p.Thumbprint)
	}
	if p.SAS != "" {
		v.FingerprintChoices = s.fingerprintChoices(p)
	}
	if p.SourceIP != nil {
		v.SourceIP = p.SourceIP.String()
		v.SourceNetwork, v.SourceProvider = classifySource(p.SourceIP)
	}
	if s.tenants != nil {
		if t, err := s.tenants.GetByID(ctx, actor.TenantID); err == nil && t != nil {
			v.OrganizationName = t.Name()
		}
	}
	if p.SensorID != nil {
		v.SensorID = p.SensorID.String()
	}
	v.TrustEligible = TrustEligible(p, actor.TenantID)
	if s.minVersion != nil && p.HostFacts.SensorVersion != "" {
		if m := s.minVersion(p.HostFacts.Product); m != "" && sensordom.CompareVersions(p.HostFacts.SensorVersion, m) < 0 {
			v.MinSensorVersion = m
		}
	}
	if s.jobRoot != nil {
		v.JobSigningRoot = s.jobRoot(ctx)
	}
	if p.RepairSensorID != nil && s.sensors != nil {
		if sen, err := s.sensors.GetByTenantAndID(ctx, actor.TenantID, *p.RepairSensorID); err == nil && sen != nil {
			v.RepairSensorID, v.RepairSensor = sen.ID.String(), sen.Name
			v.RepairReason, v.RepairBefore = p.RepairReason, repairBefore(sen)
		}
	}
	if p.LastRefusal != nil && p.Mode == sensordom.PairingReverse &&
		(p.Status == sensordom.PairingExpecting || p.Status == sensordom.PairingPending) {
		v.LastRefusal = refusalView(p.LastRefusal)
	}
	if (p.Status == sensordom.PairingPending || p.Status == sensordom.PairingExpecting) && !s.now().Before(p.ExpiresAt) {
		v.Status = string(sensordom.PairingExpired)
	}
	if s.stepUp != nil {
		if m, err := s.stepUp.StepUpMethodFor(ctx, actor.UserID.String(), actor.TenantID.String()); err == nil {
			v.StepUp = string(m)
		}
	}
	return v
}

// Lookup finds the open, revealed default-mode request with code. Unknown,
// expired, used, unrevealed and foreign re-pair codes are all ErrNotFound.
func (s *Service) Lookup(ctx context.Context, actor Actor, code string) (*View, error) {
	if s.lookupLocked(actor.UserID) {
		return nil, ErrLookupLocked
	}
	norm, err := pairing.NormalizeCode(code)
	if err != nil {
		s.lookupMissed(ctx, actor)
		return nil, ErrNotFound
	}
	hash, now := s.codeHash(norm), s.now()
	p, err := s.repo.FindOpenByCodeHash(ctx, hash, now)
	if err != nil {
		// A request that attached to this organization's own code (the
		// console command carried it): only this organization finds it.
		if p, err = s.repo.FindOpenForTenantByCodeHash(ctx, actor.TenantID, hash, now); err != nil {
			s.lookupMissed(ctx, actor)
			return nil, ErrNotFound
		}
	}
	if !s.mayClaim(ctx, actor, p) {
		s.claimRefused(ctx, actor, p)
		s.lookupMissed(ctx, actor)
		return nil, ErrNotFound
	}
	return s.view(ctx, actor, p), nil
}

// mayClaim reports whether the actor's organization may look up and approve
// a request it reached by its code. A request of the organization (reverse
// mode) always; a tenantless one only when it is for that organization, and
// a re-pair only of one of the organization's sensors.
func (s *Service) mayClaim(ctx context.Context, actor Actor, p *sensordom.Pairing) bool {
	if p.TenantID != nil {
		return *p.TenantID == actor.TenantID
	}
	if p.RepairSensorID != nil && !s.sensorInTenant(ctx, actor.TenantID, *p.RepairSensorID) {
		return false
	}
	if p.OrgHintTenantID != nil {
		return *p.OrgHintTenantID == actor.TenantID
	}
	return p.RepairSensorID != nil
}

// claimRefused tells the organization a request is for that another
// organization entered its code. The actor gets the uniform not-found
// answer, and its own audit log records nothing that confirms the code.
func (s *Service) claimRefused(ctx context.Context, actor Actor, p *sensordom.Pairing) {
	if p.OrgHintTenantID == nil || *p.OrgHintTenantID == actor.TenantID {
		return
	}
	s.log.Warn("sensor pairing: an organization entered the code of a request for another organization",
		"pairing_id", p.ID.String(), metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint))
	s.logAudit(ctx, auditapp.AuditContext{TenantID: p.OrgHintTenantID.String(), ActorEmail: actorSensor, ActorIP: ipString(p)},
		auditapp.NewFailureEvent(auditdom.ActionSensorPairingApproved, auditdom.ResourceTypeSensor, p.ID.String(), ErrOrganizationMismatch).
			WithMessage("An administrator of another organization entered the pairing code of a sensor waiting to join this organization; it was refused").
			WithSeverity(auditdom.SeverityHigh).
			WithMetadata("reason", "org_hint_mismatch").
			WithMetadata(metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint)))
}

// ExpectInput is a reverse-mode request.
type ExpectInput struct {
	Name           string
	ZoneIDs        []shared.ID
	Profile        string
	RepairSensorID *shared.ID
	// RepairReason is required with RepairSensorID and refused without it
	// (sensordom.ValidRepairReason).
	RepairReason string
}

// Expect creates a reverse-mode code for the actor's tenant.
func (s *Service) Expect(ctx context.Context, actor Actor, in ExpectInput) (*View, error) {
	var target *sensordom.Sensor
	if in.RepairSensorID != nil {
		if target = s.tenantSensor(ctx, actor.TenantID, *in.RepairSensorID); target == nil {
			return nil, ErrNotFound
		}
		// A re-pair keeps the registration: no name, zones or profile.
		if !sensordom.ValidRepairReason(in.RepairReason) || in.Name != "" || len(in.ZoneIDs) > 0 || in.Profile != "" {
			return nil, ErrInvalid
		}
	} else if in.RepairReason != "" {
		return nil, ErrInvalid
	}
	if in.Profile != "" && s.hook != nil && !s.hook.ValidProfile(in.Profile) {
		return nil, ErrInvalid
	}
	s.sweep(ctx)
	now := s.now()
	if target != nil {
		// Only the newest re-pair code of a sensor works.
		if _, err := s.repo.CloseOpenRepairs(ctx, actor.TenantID, target.ID, now); err != nil {
			return nil, err
		}
	}
	tid, uid := actor.TenantID, actor.UserID
	p := &sensordom.Pairing{ID: shared.NewID(), Mode: sensordom.PairingReverse, Status: sensordom.PairingExpecting,
		TenantID: &tid, RepairSensorID: in.RepairSensorID, RequestedName: sanitizeName(in.Name),
		RequestedZoneIDs: in.ZoneIDs, RequestedProfile: in.Profile, CreatedBy: &uid,
		CreatedAt: now, ExpiresAt: now.Add(pairing.TTL).Truncate(time.Second), RepairReason: in.RepairReason}
	var code string
	for range codeAttempts {
		c, err := pairing.NewCode()
		if err != nil {
			return nil, err
		}
		p.CodeHash = s.codeHash(c)
		err = s.repo.CreateExpectation(ctx, p)
		if errors.Is(err, shared.ErrConflict) {
			continue
		}
		if err != nil {
			return nil, err
		}
		code = c
		break
	}
	if code == "" {
		return nil, ErrCapacity
	}
	if target != nil {
		s.onRepairStarted(ctx, actor, target, p)
	} else {
		s.logAudit(ctx, s.auditContext(actor), auditapp.NewSuccessEvent(auditdom.ActionSensorPairingExpected, auditdom.ResourceTypeSensor, p.ID.String()).
			WithMessage("Created a pairing code for a new sensor").WithSeverity(auditdom.SeverityLow))
	}
	v := s.view(ctx, actor, p)
	v.Code = pairing.FormatCode(code)
	return v, nil
}

// onRepairStarted audits a re-pair code and puts it on the sensor's
// timeline. The sensor keeps working with its current key until the re-pair
// is approved.
func (s *Service) onRepairStarted(ctx context.Context, actor Actor, target *sensordom.Sensor, p *sensordom.Pairing) {
	msg := fmt.Sprintf("Created a code to re-pair sensor %q (reason: %s); its current key works until the re-pair is approved",
		target.Name, p.RepairReason)
	s.logAudit(ctx, s.auditContext(actor), auditapp.NewSuccessEvent(auditdom.ActionSensorPairingExpected, auditdom.ResourceTypeSensor, target.ID.String()).
		WithResourceName(target.Name).WithMessage(msg).WithSeverity(auditdom.SeverityMedium).
		WithMetadata(metaPairingID, p.ID.String()).WithMetadata("repair_reason", p.RepairReason))
	if s.events != nil {
		s.events.RecordEvents(ctx, []sensordom.Event{sensordom.NewEvent(actor.TenantID, target.ID, sensordom.EventRepairStarted, s.now(),
			fmt.Sprintf("%s started a re-pair (reason: %s)", actor.Email, p.RepairReason),
			map[string]any{metaPairingID: p.ID.String(), "repair_reason": p.RepairReason})})
	}
}

// GetExpectation returns a request of the actor's tenant.
func (s *Service) GetExpectation(ctx context.Context, actor Actor, id shared.ID) (*View, error) {
	s.sweep(ctx)
	p, err := s.repo.GetForTenant(ctx, actor.TenantID, id)
	if err != nil {
		return nil, ErrNotFound
	}
	return s.view(ctx, actor, p), nil
}

// ApproveInput is the approval form.
type ApproveInput struct {
	// Code is the code the approver entered (default mode): approval needs
	// it, so knowing a request id alone never lets anyone claim it.
	Code string
	// Fingerprint is the fingerprint the approver picked from
	// View.FingerprintChoices: it must be the SAS.
	Fingerprint string
	// OrganizationID is the organization the approver saw on the review;
	// it must be the session's.
	OrganizationID string
	StepUp         authapp.StepUpProof
	Name           string
	Type           sensordom.SensorType
	ZoneIDs        []shared.ID
	Profile        string
	// RepairSensorID must name the sensor the request re-pairs, and be
	// empty for a request that adds a sensor (ErrRepairNotAcknowledged).
	RepairSensorID string
	// Trusted makes the new sensor Trusted for active scanning
	// (approve_setup.go: eligible requests and profiles only, with
	// sensors:grant:widen).
	Trusted bool
	// Ranges are the private networks the sensor scans: a zone with exactly
	// these ranges gets the sensor, else a new zone is created for it, in
	// the approval transaction (sensors:zones:write).
	Ranges []string
	// Position is where the approver says the new sensor stands; empty
	// leaves it not known.
	Position sensordom.Position
}

// Approve binds the request's key to the actor's tenant (a new sensor, or
// the re-paired one). Order of checks: a picked fingerprint is present,
// the organization, step-up, then the request itself and the pick (so an
// attacker with a stolen session learns nothing about codes, and closes no
// request, without the second factor). The organization check comes before
// step-up, so a refused approval spends no second factor. A pick that is
// not the request's SAS closes the request.
func (s *Service) Approve(ctx context.Context, actor Actor, id shared.ID, in ApproveInput) (*View, error) {
	if strings.TrimSpace(in.Fingerprint) == "" {
		return nil, ErrFingerprintRequired
	}
	if in.OrganizationID != actor.TenantID.String() {
		s.logAudit(ctx, s.auditContext(actor), auditapp.NewFailureEvent(auditdom.ActionSensorPairingApproved, auditdom.ResourceTypeSensor, id.String(), ErrOrganizationMismatch).
			WithMessage("Sensor pairing approval refused: it named another organization than the session's").
			WithSeverity(auditdom.SeverityMedium).WithMetadata("named_organization_id", truncate(in.OrganizationID, 64)))
		return nil, ErrOrganizationMismatch
	}
	if s.stepUp == nil {
		return nil, ErrStepUpRequired
	}
	windowOpened, err := s.stepUp.VerifySessionStepUp(ctx, actor.UserID.String(), actor.SessionID, actor.TenantID.String(), in.StepUp)
	if err != nil {
		s.logAudit(ctx, s.auditContext(actor), auditapp.NewFailureEvent(auditdom.ActionSensorPairingApproved, auditdom.ResourceTypeSensor, id.String(), err).
			WithMessage("Sensor pairing approval refused: re-authentication failed").WithSeverity(auditdom.SeverityHigh))
		return nil, err
	}
	if in.Type == "" {
		in.Type = sensordom.SensorTypeWorker
	}
	if !in.Type.IsValid() {
		return nil, ErrInvalid
	}
	if in.Profile != "" && s.hook != nil && !s.hook.ValidProfile(in.Profile) {
		return nil, ErrInvalid
	}
	if !in.Position.IsValid() {
		return nil, ErrInvalid
	}
	now := s.now()
	// Read the request as the approver may see it (theirs, or tenantless
	// and reached through its code).
	p, err := s.claimable(ctx, actor, id, in.Code, now)
	if err != nil {
		return nil, s.goneOrReplaced(ctx, actor, id, err)
	}
	if !sameFingerprint(in.Fingerprint, p.SAS) {
		s.fingerprintMismatch(ctx, actor, p, in.Code)
		return nil, ErrFingerprintMismatch
	}
	// The profile chosen now, else the one the expectation named, else the
	// default for the sensor's type (collector for a collector, else the
	// narrow scanner default).
	profile := firstNonEmpty(in.Profile, p.RequestedProfile)
	if s.hook != nil {
		if profile == "" {
			profile = s.hook.DefaultProfileFor(in.Type)
		}
		if !s.hook.ValidProfile(profile) {
			return nil, ErrInvalid
		}
	}
	var target *sensordom.Sensor
	if p.RepairSensorID != nil {
		if target = s.tenantSensor(ctx, actor.TenantID, *p.RepairSensorID); target == nil {
			return nil, ErrNotFound
		}
	}
	if (target == nil) != (in.RepairSensorID == "") || (target != nil && in.RepairSensorID != target.ID.String()) {
		return nil, ErrRepairNotAcknowledged
	}
	name := sanitizeName(in.Name)
	if name == "" {
		name = sanitizeName(firstNonEmpty(p.RequestedName, p.HostFacts.Name, p.HostFacts.Hostname))
	}
	if name == "" {
		name = "sensor-" + p.Thumbprint[:8]
	}
	zones := in.ZoneIDs
	if len(zones) == 0 {
		zones = p.RequestedZoneIDs
	}
	if target != nil {
		// A re-pair keeps the registration: its name, zones, grant and position.
		name, zones = target.Name, nil
		if in.Trusted || len(in.Ranges) > 0 || in.Position.IsSet() {
			return nil, ErrInvalid
		}
	}
	// Trust and networks are checked before anything is written: a refusal
	// creates nothing.
	if in.Trusted {
		if err := s.authorizeTrust(ctx, actor, p, profile, true); err != nil {
			return nil, err
		}
	}
	var zone *zonePlan
	if len(in.Ranges) > 0 {
		if zone, err = s.planZone(ctx, actor, in.Ranges, profile, name); err != nil {
			return nil, err
		}
		if zone.existing != nil {
			zones = append(slices.Clone(zones), zone.existing.ID)
		}
	}
	grantZones := zones
	if zone != nil && zone.create != nil {
		grantZones = append(slices.Clone(zones), zone.create.ID)
	}
	approval := sensordom.PairingApproval{
		PairingID: p.ID, CodeHash: p.CodeHash, TenantID: actor.TenantID, ApprovedBy: actor.UserID, Now: now, ConfirmBy: now.Add(ConfirmWindow),
		SensorID: shared.NewID(), Name: name, Type: in.Type, Hostname: p.HostFacts.Hostname,
		OS: p.HostFacts.OS, Arch: p.HostFacts.Arch, Version: p.HostFacts.SensorVersion, ZoneIDs: zones, KeyID: shared.NewID(),
		Position: in.Position,
	}
	if s.hook != nil {
		approval.OnApproved = s.hook.OnApproved(actor.TenantID, profile, grantZones, actor.UserID, in.Trusted)
	}
	if zone != nil {
		approval.OnApproved = s.withZone(zone, actor, approval.OnApproved)
	}
	if p.IsEnrollment() && s.tokens != nil {
		// A request a token started keeps the token's labels.
		if t, err := s.tokens.GetEnrollmentTokenUnscoped(ctx, *p.EnrollmentTokenID); err == nil && t.TenantID == actor.TenantID {
			approval.OnApproved = withLabels(approval.OnApproved, actor.TenantID, t.Labels)
		}
	}
	res, err := s.repo.Approve(ctx, approval, nil)
	if err != nil {
		if errors.Is(err, sensordom.ErrEnrollmentTokenUnusable) {
			// The token that started the request was revoked or expired
			// after the request was listed: it approves nothing.
			s.logAudit(ctx, s.auditContext(actor), auditapp.NewFailureEvent(auditdom.ActionSensorPairingApproved, auditdom.ResourceTypeSensor, id.String(), err).
				WithMessage("Sensor pairing approval refused: the enrollment token that started the request was revoked or has expired").
				WithSeverity(auditdom.SeverityMedium))
			return nil, ErrNotFound
		}
		return nil, s.goneOrReplaced(ctx, actor, id, err)
	}
	s.onApproved(ctx, actor, res, name, profile, in.Position, windowOpened)
	if zone != nil {
		s.auditZone(ctx, actor, zone, res.SensorID, name)
	}
	if in.Trusted && s.hook != nil {
		s.hook.TrustedAtApproval(ctx, grantActor(actor, true), res.SensorID)
	}
	return s.view(ctx, actor, res.Pairing), nil
}

// goneOrReplaced turns a not-found answer about the actor's own request
// into ErrReplaced when its sensor started again and the newer request
// waits: the approver then checks the new code instead of giving up. Every
// other error passes unchanged.
func (s *Service) goneOrReplaced(ctx context.Context, actor Actor, id shared.ID, err error) error {
	if !errors.Is(err, sensordom.ErrPairingNotFound) || s.tokens == nil {
		return err
	}
	if ok, rerr := s.tokens.ReplacedByRepeat(ctx, actor.TenantID, id, s.now()); rerr != nil {
		s.log.Warn("sensor pairing: check for a repeated start", "error", logger.SanitizeError(rerr))
	} else if ok {
		return ErrReplaced
	}
	return ErrNotFound
}

// claimable reads an open, revealed request the actor may approve: one of
// their tenant (reverse mode), or a tenantless default-mode request whose
// code they entered. The repository's approval re-checks every condition
// under a row lock.
func (s *Service) claimable(ctx context.Context, actor Actor, id shared.ID, code string, now time.Time) (*sensordom.Pairing, error) {
	if p, err := s.repo.GetForTenant(ctx, actor.TenantID, id); err == nil {
		if p.Status == sensordom.PairingPending && p.Revealed() && now.Before(p.ExpiresAt) {
			return p, nil
		}
		return nil, ErrNotFound
	}
	norm, err := pairing.NormalizeCode(code)
	if err != nil {
		return nil, ErrNotFound
	}
	p, err := s.repo.FindOpenByCodeHash(ctx, s.codeHash(norm), now)
	if err != nil || p.ID != id {
		return nil, ErrNotFound
	}
	if !s.mayClaim(ctx, actor, p) {
		s.claimRefused(ctx, actor, p)
		return nil, ErrNotFound
	}
	return p, nil
}

func (s *Service) onApproved(ctx context.Context, actor Actor, res *sensordom.PairingApprovalResult, name, profile string, position sensordom.Position, stepUpWindow bool) {
	p := res.Pairing
	action, verb := auditdom.ActionSensorPairingApproved, "paired"
	if res.Repair {
		action, verb = auditdom.ActionSensorRepaired, "re-paired"
	}
	from := "an unknown address"
	if p.SourceIP != nil {
		from = p.SourceIP.String()
	}
	msg := fmt.Sprintf("Sensor %q %s by %s from %s; fingerprint %s (%s), grant profile %s",
		name, verb, actor.Email, from, p.SAS, pairing.KeyFingerprint(p.Thumbprint), profile)
	ev := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeSensor, res.SensorID.String()).
		WithResourceName(name).WithMessage(msg).WithSeverity(auditdom.SeverityHigh).
		WithMetadata(metaPairingID, p.ID.String()).WithMetadata("sas", p.SAS).
		// The approval's proof opened the session's re-authentication window.
		WithMetadata("step_up_window_opened", stepUpWindow).
		WithMetadata(metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint)).
		WithMetadata("source_ip", from).WithMetadata("host_facts", p.HostFacts).
		WithMetadata("grant_profile", profile).WithMetadata("revoked_keys", res.RevokedKeys)
	if position.IsSet() {
		ev = ev.WithMetadata("position", string(position))
	}
	s.logAudit(ctx, s.auditContext(actor), ev)
	code := "sensor.paired"
	if res.Repair {
		code = "sensor.repaired"
	}
	var fromParam any = from
	if p.SourceIP == nil {
		fromParam = notificationdom.Msg("sensor.unknown_address")
	}
	s.notifyAdminsMsg(ctx, actor.TenantID,
		notificationdom.Msg(code, "sensor", name, "by", actor.Email, "from", fromParam, "sas", p.SAS,
			metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint), "profile", sensorProfileMessage(profile)),
		"Sensor "+verb+": "+name,
		pairedNoticeBody(name, verb, actor.Email, ipString(p), p.SAS, pairing.KeyFingerprint(p.Thumbprint), profile), "high")
	if res.Repair {
		s.onRepaired(ctx, actor, res, name)
	}
}

// onRepaired puts the re-pair on the sensor's timeline and takes back the
// commands the sensor held under a lease: they were claimed with a key that
// is now revoked, so routed scan work goes back to the queue and the rest
// fails; whatever the old holder sends later fails the lease fence.
func (s *Service) onRepaired(ctx context.Context, actor Actor, res *sensordom.PairingApprovalResult, name string) {
	p := res.Pairing
	details := map[string]any{metaPairingID: p.ID.String(), metaKeyFingerprint: pairing.KeyFingerprint(p.Thumbprint),
		"revoked_keys": res.RevokedKeys, "repair_reason": p.RepairReason}
	var requeued, failed int
	if s.releaser != nil {
		released, err := s.releaser.ReleaseHeldBySensor(ctx, actor.TenantID, res.SensorID,
			commanddom.SensorKeyReplacedRequeuedMessage, commanddom.SensorKeyReplacedFailedMessage)
		if err != nil {
			s.log.Error("re-pair: release the sensor's leased commands; they wait for their lease to expire",
				"sensor_id", res.SensorID.String(), "error", logger.SanitizeError(err))
		}
		for _, rc := range released {
			if rc.Requeued {
				requeued++
			} else {
				failed++
			}
		}
		details["commands_requeued"], details["commands_failed"] = requeued, failed
	}
	if s.events != nil {
		s.events.RecordEvents(ctx, []sensordom.Event{sensordom.NewEvent(actor.TenantID, res.SensorID, sensordom.EventRepaired, s.now(),
			fmt.Sprintf("%s approved the re-pair of %s; %d earlier key(s) revoked, %d command(s) re-queued, %d failed; trust is New",
				actor.Email, name, res.RevokedKeys, requeued, failed), details)})
	}
}

// Deny refuses an open request: one of the actor's organization, or a
// tenantless default-mode request whose code the actor entered (like an
// approval, the id alone is never enough).
func (s *Service) Deny(ctx context.Context, actor Actor, id shared.ID, code string) error {
	codeHash := ""
	if norm, err := pairing.NormalizeCode(code); err == nil {
		codeHash = s.codeHash(norm)
	}
	p, err := s.repo.Deny(ctx, actor.TenantID, id, actor.UserID, codeHash, s.now())
	if err != nil {
		return s.goneOrReplaced(ctx, actor, id, ErrNotFound)
	}
	from := ""
	if p.SourceIP != nil {
		from = p.SourceIP.String()
	}
	s.logAudit(ctx, s.auditContext(actor), auditapp.NewSuccessEvent(auditdom.ActionSensorPairingDenied, auditdom.ResourceTypeSensor, p.ID.String()).
		WithMessage("Denied a sensor pairing request; fingerprint "+p.SAS).WithSeverity(auditdom.SeverityMedium).
		WithMetadata(metaKeyFingerprint, pairing.KeyFingerprint(p.Thumbprint)).WithMetadata("source_ip", from))
	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func (s *Service) sensorInTenant(ctx context.Context, tenantID, id shared.ID) bool {
	return s.tenantSensor(ctx, tenantID, id) != nil
}

// tenantSensor is the tenant's own, not revoked sensor id (a re-pair
// target), or nil.
func (s *Service) tenantSensor(ctx context.Context, tenantID, id shared.ID) *sensordom.Sensor {
	if s.sensors == nil {
		return nil
	}
	sen, err := s.sensors.GetByTenantAndID(ctx, tenantID, id)
	if err != nil || sen == nil || sen.IsShared() || sen.Status == sensordom.SensorStatusRevoked {
		return nil
	}
	return sen
}

func (s *Service) auditContext(a Actor) auditapp.AuditContext {
	return auditapp.AuditContext{TenantID: a.TenantID.String(), ActorID: a.UserID.String(), ActorEmail: a.Email,
		ActorIP: a.IP, UserAgent: a.UserAgent, SessionID: a.SessionID}
}

func (s *Service) logAudit(ctx context.Context, actx auditapp.AuditContext, ev auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, actx, ev); err != nil {
		s.log.Warn("sensor pairing audit failed", "error", err)
	}
}

// sensorProfileMessage is the nested message for a grant profile (the
// profile names use hyphens; a code segment may not).
func sensorProfileMessage(profile string) *notificationdom.Message {
	seg := strings.ReplaceAll(profile, "-", "_")
	switch seg {
	case "legacy_broad", "easm_external", "internal_network_scanner", "authenticated_scanner", "collector",
		"scan_connector", "ci_runner", "endpoint_agent", "ai_worker", "custom":
	default:
		seg = "other"
	}
	return notificationdom.Msg("sensor.profile." + seg)
}

// notifyAdminsMsg is notifyAdmins with the language-neutral message.
func (s *Service) notifyAdminsMsg(ctx context.Context, tenantID shared.ID, m *notificationdom.Message, title, body, severity string) {
	if s.admins == nil || s.notifier == nil {
		return
	}
	ids, err := s.admins.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		s.log.Warn("list admins for sensor notice", "error", err)
		return
	}
	for _, id := range ids {
		uid := id
		if err := s.notifier.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeSensorSecurity, Title: title, Body: body, Message: m, Severity: severity,
			ResourceType: "sensor", URL: "/sensors",
		}); err != nil {
			s.log.Warn("notify admin of sensor pairing", "error", err)
		}
	}
}

// sweep expires stale requests at most once a minute (opportunistic, on the
// start path; nothing depends on it for correctness: every read checks the
// expiry itself, and a pending key never authenticates).
func (s *Service) sweep(ctx context.Context) {
	s.sweepMu.Lock()
	now := s.now()
	if now.Sub(s.lastSweep) < sweepEvery {
		s.sweepMu.Unlock()
		return
	}
	s.lastSweep = now
	s.sweepMu.Unlock()
	s.flushRefusedStarts(ctx, now)
	if _, err := s.repo.ExpireForPlatform(ctx, now, now.Add(-PurgeAfter)); err != nil {
		s.log.Warn("sensor pairing sweep failed", "error", err)
		return
	}
	removed, err := s.repo.RemoveUnconfirmedSensors(ctx)
	if err != nil {
		s.log.Warn("sensor pairing sweep: remove unconfirmed sensors", "error", err)
		return
	}
	for _, r := range removed {
		s.log.Info("removed a sensor whose pairing was approved but never confirmed",
			"sensor_id", r.ID.String(), "tenant_id", r.TenantID.String())
		s.logAudit(ctx, auditapp.AuditContext{TenantID: r.TenantID.String(), ActorEmail: actorSensor},
			auditapp.NewSuccessEvent(auditdom.ActionSensorDeleted, auditdom.ResourceTypeSensor, r.ID.String()).
				WithResourceName(r.Name).
				WithMessage("Removed sensor "+r.Name+": its pairing was approved but the sensor never confirmed it within 10 minutes, so it never had a working key").
				WithSeverity(auditdom.SeverityLow).WithMetadata("reason", "pairing_not_confirmed"))
	}
}

// Refusal is a refused start that carried a code.
type Refusal struct {
	Code       string
	PublicKey  []byte
	SourceIP   net.IP
	Reason     string
	ClockSkew  time.Duration
	RetryAfter time.Duration
}

// RecordRefusal notes a refused start on its code's open expectation, so
// the console's waiting step can say why no sensor arrived. Only the
// expectation's organization reads it; the sensor's answer is unchanged.
// Call it only for a start whose signature verified with the key in its
// body. Best effort: a failure is logged, never returned.
func (s *Service) RecordRefusal(ctx context.Context, r Refusal) {
	if s == nil {
		return
	}
	norm, err := pairing.NormalizeCode(r.Code)
	if err != nil {
		return
	}
	thumb := sensorsig.Thumbprint(r.PublicKey)
	details := map[string]any{metaKeyFingerprint: pairing.KeyFingerprint(thumb)}
	if r.SourceIP != nil {
		details["source_ip"] = r.SourceIP.String()
	}
	if r.Reason == sensordom.RefusalClockSkew {
		details["clock_offset_seconds"] = int64(r.ClockSkew / time.Second)
	}
	if r.RetryAfter > 0 {
		details["retry_after_seconds"] = int64(r.RetryAfter / time.Second)
	}
	if err := s.repo.RecordRefusalUnscoped(ctx, s.codeHash(norm), thumb, r.Reason, details, s.now()); err != nil {
		s.log.Warn("record sensor pairing refusal", "error", logger.SanitizeError(err))
	}
}

func (s *Service) lookupLocked(user shared.ID) bool {
	s.lookupMu.Lock()
	defer s.lookupMu.Unlock()
	cut := s.now().Add(-LookupFailureWindow)
	kept := s.lookupFailures[user][:0]
	for _, t := range s.lookupFailures[user] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	s.lookupFailures[user] = kept
	return len(kept) >= LookupFailureLimit
}

// lookupFailed counts a failed lookup and reports whether this one locked
// the user's lookups.
func (s *Service) lookupFailed(user shared.ID) bool {
	s.lookupMu.Lock()
	defer s.lookupMu.Unlock()
	s.lookupFailures[user] = append(s.lookupFailures[user], s.now())
	return len(s.lookupFailures[user]) == LookupFailureLimit
}

// lookupMissed counts a failed lookup; the one that locks the user's
// lookups is audited (code guessing, or codes sent by someone else).
func (s *Service) lookupMissed(ctx context.Context, actor Actor) {
	if !s.lookupFailed(actor.UserID) {
		return
	}
	s.logAudit(ctx, s.auditContext(actor), auditapp.NewFailureEvent(auditdom.ActionSensorPairingLookupLocked, auditdom.ResourceTypeSensor, actor.UserID.String(), ErrLookupLocked).
		WithMessage(fmt.Sprintf("Pairing code lookups locked for this user after %d failed lookups within %s", LookupFailureLimit, LookupFailureWindow)).
		WithSeverity(auditdom.SeverityHigh))
}

// sanitizeHostFacts bounds and cleans the claims a sensor sent.
func sanitizeHostFacts(h pairing.HostFacts) sensordom.PairingHostFacts {
	return sensordom.PairingHostFacts{
		Hostname: cleanFact(h.Hostname), OS: cleanFact(h.OS), Arch: cleanFact(h.Arch),
		SensorVersion: cleanFact(h.SensorVersion), SDKVersion: cleanFact(h.SDKVersion),
		Product: cleanFact(h.Product), InstanceID: sensordom.SanitizeInstanceID(h.InstanceID), Name: sanitizeName(h.Name),
	}
}

// cleanFact keeps printable characters except bidi controls, bounded.
func cleanFact(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Bidi_Control, r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxHostFact {
			break
		}
	}
	return b.String()
}

func sanitizeName(s string) string {
	s = cleanFact(s)
	if len(s) > maxNameLen {
		s = s[:maxNameLen]
	}
	return s
}

// classifySource says whether a request came from a private or a public
// address, and from which known edge or hosting provider.
func classifySource(ip net.IP) (network, provider string) {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return "", ""
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return "private", ""
	}
	return "public", edgeaddr.Default().Address(a.String(), "", "").Provider
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// PublicKeyFor returns the key a pairing request is bound to, when the
// request exists and was made with the key with this thumbprint.
func (s *Service) PublicKeyFor(ctx context.Context, id shared.ID, thumbprint string) (ed25519.PublicKey, error) {
	p, err := s.repo.GetForKeyUnscoped(ctx, id, thumbprint)
	if err != nil || len(p.PublicKey) != ed25519.PublicKeySize {
		return nil, ErrNotFound
	}
	return ed25519.PublicKey(p.PublicKey), nil
}
