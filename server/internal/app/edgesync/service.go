// Package edgesync runs external attack-surface sync links
// (docs/rfcs/RFC-159-external-asm-pull-sync.md, architecture:
// docs/architecture/external-asm-sync.md).
//
// An edge sensor on the internet scans the organization's public scope and
// writes sealed, signed result pages to a mailbox the organization owns.
// One of the organization's relay sensors ferries those objects in a signed
// connector_sync job (tool edge_sync); the platform itself opens every
// object with the link's keys and verifies the edge's pinned signature. The
// relay holds no link key, and the platform makes no outbound connection.
//
// Only the public scope document leaves: BuildScope leaves out internal
// entries and the contract refuses any that slip through. Edge data is
// evidence, never authority (ingest BindingEdge): it never widens scope,
// never authorizes a scan, never confirms ownership alone, never overrides
// a person, never closes another source's finding, and "gone" marks only
// the edge's own source record stale.
package edgesync

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/contract/syncfeed"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/versions"
	"github.com/openctemio/openctem/server/pkg/crypto"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Fixed values of the relay job and the cadence.
const (
	// ToolName is the tool of the relay's connector_sync job. A relay sensor
	// needs a grant that admits it (collector:edge_sync).
	ToolName = sensordom.ToolEdgeSync
	// Provider is the payload's provider for the relay's connector.
	Provider = "edge"
	// SyncInterval is the pull cadence per link, with ±20 % jitter.
	SyncInterval = 15 * time.Minute
	// MoreDelay is the wait before the next pull when the relay stopped at
	// its bounds with pages left.
	MoreDelay = time.Minute
	// CommandTTL bounds one relay job.
	CommandTTL = 30 * time.Minute
	// MaxPagesPerSync and MaxBytesPerSync bound what one job brings back.
	MaxPagesPerSync = 32
	MaxBytesPerSync = 128 << 20
	// MaxObjectsPerCommand bounds the objects a relay may upload for one
	// job: the pages plus the index and the hello.
	MaxObjectsPerCommand = MaxPagesPerSync + 2
	// ApprovalTTL is how long a link may wait for a person to compare the
	// check after the edge's hello arrived; past it the link fails and its
	// keys are wiped (the edge is paired again with a new code).
	ApprovalTTL = 24 * time.Hour
	// maxStaleRetries is how often a console action re-reads a link that
	// another writer changed meanwhile, before it gives up.
	maxStaleRetries = 4
	// ScopeTTL is the life of a scope document (owner decision D4).
	ScopeTTL = 30 * 24 * time.Hour
	// ScopeRefresh is how old a delivered scope document may get before a
	// fresh one replaces it, so the edge never runs into the expiry.
	ScopeRefresh = 7 * 24 * time.Hour
	// MaxRevokeAttempts is how many relay jobs try to deliver the revoked
	// scope document before the platform stops anyway.
	MaxRevokeAttempts = 3
	// maxReportDepth bounds the nesting of one CTIS report.
	maxReportDepth = syncfeed.MaxDepth
)

// Error classes recorded on a link (never attacker-chosen text).
const (
	ErrClassSignature         = "signature"
	ErrClassOpen              = "open_refused"
	ErrClassReplay            = "replay"
	ErrClassGap               = "gap"
	ErrClassChain             = "chain"
	ErrClassClock             = "clock"
	ErrClassBody              = "body_refused"
	ErrClassIngest            = "ingest_failed"
	ErrClassHello             = "hello_refused"
	ErrClassIndex             = "index_refused"
	ErrClassRelay             = "relay_unavailable"
	ErrClassCommand           = "command_failed"
	ErrClassPairingExpired    = "pairing_expired"
	ErrClassApprovalExpired   = "approval_expired"
	ErrClassScope             = "scope_refused"
	ErrClassScopeEmpty        = "scope_empty"
	ErrClassKeys              = "keys_unavailable"
	ErrClassRevokeUndelivered = "revoke_undelivered"
	ErrClassApprovalAttempts  = "approval_attempts"
)

// Errors returned to callers.
var (
	ErrUnavailable  = errors.New("edgesync: secret encryption is not configured")
	ErrNoRelease    = errors.New("edgesync: this platform release names no pinned sensor image")
	ErrRelay        = fmt.Errorf("%w: the relay sensor cannot run edge sync", shared.ErrValidation)
	ErrTransport    = fmt.Errorf("%w: invalid transport or allowed addresses", edgelink.ErrInvalid)
	ErrNotOpen      = errors.New("edgesync: no open edge sync job for this sensor")
	ErrObject       = errors.New("edgesync: object refused")
	ErrObjectTooBig = errors.New("edgesync: object too large")
)

// SensorReader reads the tenant's own sensors.
type SensorReader interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error)
	List(ctx context.Context, filter sensordom.Filter, page pagination.Pagination) (pagination.Result[*sensordom.Sensor], error)
}

// GrantReader reads a sensor's grant.
type GrantReader interface {
	Get(ctx context.Context, tenantID, sensorID shared.ID) (*sensordom.Grant, error)
}

// CommandStore creates and reads the tenant's commands.
type CommandStore interface {
	Create(ctx context.Context, cmd *command.Command) error
	Update(ctx context.Context, cmd *command.Command) error
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*command.Command, error)
}

// Ingester is the existing ingest path.
type Ingester interface {
	Ingest(ctx context.Context, agt *sensordom.Sensor, input ingest.Input) (*ingest.Output, error)
}

// StaleMarker marks a link's own source records stale.
type StaleMarker interface {
	MarkEdgeSourceGone(ctx context.Context, tenantID shared.ID, sender string, assetNames, findingKeys []string, reason string, at time.Time) (int64, error)
	MarkEdgeSourceNotSeenSince(ctx context.Context, tenantID shared.ID, sender string, since, at time.Time) (int64, error)
}

// ScopeSource reads the tenant's own scope.
type ScopeSource interface {
	ActiveTargets(ctx context.Context, tenantID shared.ID) ([]*scopedom.Target, error)
	ActiveExclusions(ctx context.Context, tenantID shared.ID) ([]*scopedom.Exclusion, error)
	VerifiedDomainNames(ctx context.Context, tenantID shared.ID) ([]string, error)
}

// AuditLogger records audit events.
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Notifier queues an organization notification (the outbox).
type Notifier interface {
	Enqueue(ctx context.Context, params outbox.EnqueueParams) error
}

// Service runs edge links.
type Service struct {
	links    edgelink.Repository
	sensors  SensorReader
	grants   GrantReader
	commands CommandStore
	ingester Ingester
	stale    StaleMarker
	scope    ScopeSource
	enc      crypto.Encryptor
	audit    AuditLogger
	notify   Notifier
	codeKey  []byte
	log      *logger.Logger
	now      func() time.Time
	jitter   func(time.Duration) time.Duration
	// image names the edge sensor image of the install command: the
	// platform release's pinned sensor, never "latest".
	image func() string
}

// Deps are the service's collaborators.
type Deps struct {
	Links    edgelink.Repository
	Sensors  SensorReader
	Grants   GrantReader
	Commands CommandStore
	Ingester Ingester
	Stale    StaleMarker
	Scope    ScopeSource
	Enc      crypto.Encryptor
	Audit    AuditLogger
	Notify   Notifier
	// CodePepper keys the stored hash of pairing codes.
	CodePepper string
	Log        *logger.Logger
}

// defaultImage is the scanning sensor's image as this platform release
// pins it (the same reference the sensor install snippets use: the release
// the platform was built with, or the newer one its signed release feed
// named, with its digest when known).
func defaultImage() string {
	if p, ok := versions.LookupProduct(versions.DefaultProductID); ok && p.Image != "" && p.Latest != "" {
		return p.ImageRef()
	}
	return ""
}

// NewService creates the service.
func NewService(d Deps) *Service {
	return &Service{
		links: d.Links, sensors: d.Sensors, grants: d.Grants, commands: d.Commands, ingester: d.Ingester,
		stale: d.Stale, scope: d.Scope, enc: d.Enc, audit: d.Audit, notify: d.Notify,
		codeKey: []byte(d.CodePepper), log: d.Log.With("service", "edgesync"),
		now: time.Now, jitter: defaultJitter, image: defaultImage,
	}
}

func (s *Service) canEncrypt() bool {
	if s.enc == nil || len(s.codeKey) == 0 {
		return false
	}
	_, noop := s.enc.(*crypto.NoOpEncryptor)
	return !noop
}

// keyBlob is a stored key: bound to its tenant, row and purpose, so a
// ciphertext copied to another row or column does not open.
type keyBlob struct {
	V      int    `json:"v"`
	Tenant string `json:"tid"`
	Link   string `json:"lid"`
	Kind   string `json:"kind"`
	Value  []byte `json:"value"`
}

const (
	keySign    = "sign"
	keyDecrypt = "decrypt"
)

func (s *Service) sealKey(l *edgelink.Link, kind string, v []byte) (string, error) {
	b, err := json.Marshal(keyBlob{V: 1, Tenant: l.TenantID.String(), Link: l.ID.String(), Kind: kind, Value: v})
	if err != nil {
		return "", err
	}
	return s.enc.EncryptString(string(b))
}

func (s *Service) openKey(l *edgelink.Link, kind, sealed string) ([]byte, error) {
	if sealed == "" || !s.canEncrypt() {
		return nil, ErrUnavailable
	}
	plain, err := s.enc.DecryptString(sealed)
	if err != nil {
		return nil, fmt.Errorf("edgesync: key does not open: %w", ErrUnavailable)
	}
	var k keyBlob
	if err := json.Unmarshal([]byte(plain), &k); err != nil || k.V != 1 || k.Tenant != l.TenantID.String() ||
		k.Link != l.ID.String() || k.Kind != kind || len(k.Value) == 0 {
		return nil, fmt.Errorf("edgesync: key belongs elsewhere: %w", ErrUnavailable)
	}
	return k.Value, nil
}

// linkKeys are the platform's keys of a link.
type linkKeys struct {
	sign *syncfeed.Signer
	dec  *syncfeed.DecryptionKey
}

func (s *Service) keys(l *edgelink.Link) (*linkKeys, error) {
	seed, err := s.openKey(l, keySign, l.SignSeedEnc)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, ErrUnavailable
	}
	signer, err := syncfeed.NewSigner(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, err
	}
	raw, err := s.openKey(l, keyDecrypt, l.DecryptKeyEnc)
	if err != nil {
		return nil, err
	}
	dec, err := syncfeed.ParseDecryptionKey(raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &linkKeys{sign: signer, dec: dec}, nil
}

// codeHash is the keyed hash a pairing code is stored under.
func (s *Service) codeHash(code string) string {
	n, err := syncfeed.NormalizePairingCode(code)
	if err != nil {
		n = code
	}
	m := hmac.New(sha256.New, s.codeKey)
	m.Write([]byte("openctem/edge-pairing/code/v1\x00"))
	m.Write([]byte(n))
	return hex.EncodeToString(m.Sum(nil))
}

// CreateInput is a new link.
type CreateInput struct {
	TenantID      shared.ID
	ActorID       *shared.ID
	Name          string
	Mailbox       string
	RelaySensorID string
	// Transport is how pages travel; "" is the bucket.
	Transport string
	// AllowedAddresses are the source ranges a public outbox accepts.
	AllowedAddresses []string
}

// CreateResult is a new link with its pairing code, shown once.
type CreateResult struct {
	Link        View   `json:"link"`
	PairingCode string `json:"pairing_code"`
	// Commands are the setup steps in the order a person runs them.
	Commands []SetupCommand `json:"commands"`
	// InstallCommand is the command of Commands that starts the edge (kept
	// for clients that show one command).
	InstallCommand string `json:"install_command"`
	ExpiresAt      string `json:"expires_at"`
}

// Create makes a link: its id, the platform's keys and a pairing code. The
// sealed offer goes out with the next relay job.
func (s *Service) Create(ctx context.Context, in CreateInput, actx auditapp.AuditContext) (*CreateResult, error) {
	if !s.canEncrypt() {
		return nil, ErrUnavailable
	}
	img := s.image()
	if img == "" {
		return nil, ErrNoRelease
	}
	name, err := edgelink.CleanName(in.Name)
	if err != nil {
		return nil, err
	}
	mailbox := strings.TrimSpace(in.Mailbox)
	if !edgelink.ValidMailbox(mailbox) {
		return nil, fmt.Errorf("%w: mailbox must be a short name (lower-case letters, digits, '_' or '-')", edgelink.ErrInvalid)
	}
	transport := edgelink.Transport(in.Transport)
	if transport == "" {
		transport = edgelink.TransportBucket
	}
	if !transport.Valid() {
		return nil, fmt.Errorf("%w: transport", ErrTransport)
	}
	allowed, err := cleanAllowed(transport, in.AllowedAddresses)
	if err != nil {
		return nil, err
	}
	relayID, err := shared.IDFromString(in.RelaySensorID)
	if err != nil {
		return nil, fmt.Errorf("%w: relay sensor", edgelink.ErrInvalid)
	}
	if err := s.checkRelay(ctx, in.TenantID, relayID); err != nil {
		return nil, err
	}
	now := s.now().UTC()

	linkID, err := syncfeed.NewLinkID()
	if err != nil {
		return nil, err
	}
	signer, err := syncfeed.GenerateSigner()
	if err != nil {
		return nil, err
	}
	dec, err := syncfeed.GenerateDecryptionKey()
	if err != nil {
		return nil, err
	}
	code, err := syncfeed.NewPairingCode()
	if err != nil {
		return nil, err
	}
	expires := now.Add(syncfeed.PairingCodeTTL)
	offer, err := syncfeed.SealOffer(code, signer, syncfeed.Offer{
		Link: linkID.String(), SignKey: signer.Public(), EncKey: dec.Public().Bytes(), ExpiresAt: expires,
	})
	if err != nil {
		return nil, err
	}
	offerName, err := syncfeed.OfferName(code)
	if err != nil {
		return nil, err
	}
	l := &edgelink.Link{
		ID: shared.NewID(), TenantID: in.TenantID, Name: name, LinkID: linkID, Mailbox: mailbox,
		RelaySensorID: &relayID, Status: edgelink.StatusPairing, Transport: transport, PairingCodeHash: s.codeHash(code),
		OfferName: offerName, OfferObject: offer, OfferExpiresAt: &expires, NextSyncAt: &now, CreatedBy: in.ActorID,
	}
	if l.SignSeedEnc, err = s.sealKey(l, keySign, signer.Seed()); err != nil {
		return nil, err
	}
	decBytes, err := dec.Bytes()
	if err != nil {
		return nil, err
	}
	if l.DecryptKeyEnc, err = s.sealKey(l, keyDecrypt, decBytes); err != nil {
		return nil, err
	}
	// The bounds and the insert are one atomic step: concurrent creates
	// cannot pass the limits together.
	if err := s.links.CreateLimited(ctx, l, edgelink.MaxLinksPerTenant, edgelink.MaxCreatesPerHour, now.Add(-time.Hour)); err != nil {
		return nil, err
	}
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkCreated, auditdom.ResourceTypeEdgeLink, l.ID.String()).
		WithResourceName(l.Name).WithMessage("An edge sensor link was created; pairing started").
		WithMetadata("relay_sensor_id", relayID.String()).WithMetadata("mailbox", l.Mailbox).
		WithMetadata("transport", string(l.Transport)).WithMetadata("setup_commands_shown", true))
	commands, start := setupCommands(setup{code: code, image: img, mailbox: l.Mailbox, transport: transport, allowed: allowed})
	return &CreateResult{
		Link: s.view(l), PairingCode: code, Commands: commands, InstallCommand: start,
		ExpiresAt: expires.Format(time.RFC3339),
	}, nil
}

// List returns the tenant's links.
func (s *Service) List(ctx context.Context, tenantID shared.ID) ([]View, error) {
	links, err := s.links.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(links))
	for _, l := range links {
		out = append(out, s.view(l))
	}
	return out, nil
}

// Get returns one of the tenant's links.
func (s *Service) Get(ctx context.Context, tenantID, id shared.ID) (*View, error) {
	l, err := s.links.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	v := s.view(l)
	return &v, nil
}

// normalizeCheck keeps the digits of a typed check.
func normalizeCheck(c string) string {
	var b strings.Builder
	for _, r := range c {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Approve pins the edge's keys after a person typed the check the edge
// printed on its own host; the platform never shows it. A wrong check is
// refused, counted and audited, and the fifth ends the pairing.
func (s *Service) Approve(ctx context.Context, tenantID, id shared.ID, check string, actorID *shared.ID, actx auditapp.AuditContext) (*View, error) {
	for range maxStaleRetries {
		l, err := s.links.Get(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		now := s.now().UTC()
		if l.Status != edgelink.StatusAwaitingApproval || l.HelloCheck == "" || len(l.HelloSignPub) == 0 ||
			approvalExpired(l, now) {
			return nil, edgelink.ErrState
		}
		want, got := normalizeCheck(l.HelloCheck), normalizeCheck(check)
		if len(got) != 12 || subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
			err := s.refuseCheck(ctx, l, now, actx)
			if errors.Is(err, edgelink.ErrStale) {
				continue
			}
			return nil, err
		}
		l.EdgeSignPub, l.EdgeEncPub = l.HelloSignPub, l.HelloEncPub
		l.HelloSignPub, l.HelloEncPub = nil, nil
		l.Status, l.ApprovedAt, l.ApprovedBy = edgelink.StatusActive, &now, actorID
		l.OfferObject, l.OfferName, l.PairingCodeHash = nil, "", ""
		l.NextSyncAt = &now
		if err := s.refreshScope(ctx, l, true); err != nil {
			l.SetError(ErrClassScope, now)
		}
		// The write is conditional on the version read above: a revoke (or an
		// expiry sweep, or a counted wrong check) that landed meanwhile wins,
		// and this re-reads.
		if err := s.links.Update(ctx, l); err != nil {
			if errors.Is(err, edgelink.ErrStale) {
				continue
			}
			return nil, err
		}
		s.logAudit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkApproved, auditdom.ResourceTypeEdgeLink, l.ID.String()).
			WithResourceName(l.Name).WithMessage("An edge sensor was approved after its check was compared").
			WithMetadata("edge_version", l.HelloVersion).WithMetadata("edge_key", syncfeed.KeyID(l.EdgeSignPub)))
		v := s.view(l)
		return &v, nil
	}
	return nil, edgelink.ErrStale
}

// refuseCheck counts one wrong check against the pairing and ends it at
// edgelink.MaxApproveTries. A person learns "wrong" only after the count is
// written: the write needs the version that was read, so parallel tries
// cannot answer without being counted (ErrStale: read again).
func (s *Service) refuseCheck(ctx context.Context, l *edgelink.Link, now time.Time, actx auditapp.AuditContext) error {
	l.ApproveFailures++
	ended := l.ApproveFailures >= edgelink.MaxApproveTries
	var openCmd *shared.ID
	if ended {
		openCmd, l.OpenCommandID = l.OpenCommandID, nil
		l.WipeKeys()
		l.Status, l.NextSyncAt = edgelink.StatusFailed, nil
		l.SetError(ErrClassApprovalAttempts, now)
	}
	if err := s.links.Update(ctx, l); err != nil {
		return err
	}
	if ended {
		s.dropOpenJob(ctx, l.TenantID, openCmd)
	}
	s.logAudit(ctx, actx, auditapp.NewDeniedEvent(auditdom.ActionEdgeLinkApproveRefused, auditdom.ResourceTypeEdgeLink,
		l.ID.String(), "check_mismatch").WithResourceName(l.Name).
		WithMetadata("wrong_tries", l.ApproveFailures).WithMetadata("pairing_ended", ended))
	if ended {
		return edgelink.ErrTooManyTries
	}
	return edgelink.ErrCheckMismatch
}

// approvalExpired reports whether a link has waited longer than ApprovalTTL
// for a person to compare the check.
func approvalExpired(l *edgelink.Link, now time.Time) bool {
	return l.Status == edgelink.StatusAwaitingApproval && l.HelloReceivedAt != nil &&
		now.After(l.HelloReceivedAt.Add(ApprovalTTL))
}

// Revoke ends a link. An approved edge gets a revoked scope document (it
// stops and deletes its keys and results); the platform stops pulling once
// that document is out or after MaxRevokeAttempts jobs, and wipes its keys.
// Data already ingested stays.
func (s *Service) Revoke(ctx context.Context, tenantID, id shared.ID, actx auditapp.AuditContext) (*View, error) {
	for range maxStaleRetries {
		l, err := s.links.Get(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		if l.Status == edgelink.StatusRevoked || l.Status == edgelink.StatusFailed || l.Status == edgelink.StatusRevoking {
			return nil, edgelink.ErrState
		}
		now := s.now().UTC()
		openCmd := l.OpenCommandID
		if l.Status == edgelink.StatusActive && len(l.EdgeEncPub) > 0 {
			if err := s.sealRevoked(l); err == nil {
				l.Status, l.NextSyncAt = edgelink.StatusRevoking, &now
			} else {
				s.wipe(l, now)
			}
		} else {
			s.wipe(l, now)
		}
		// The open relay job (if any) belongs to the old state: the link lets
		// go of it, so the relay's later uploads find no open job.
		l.OpenCommandID = nil
		if err := s.links.Update(ctx, l); err != nil {
			if errors.Is(err, edgelink.ErrStale) {
				continue
			}
			return nil, err
		}
		s.dropOpenJob(ctx, l.TenantID, openCmd)
		s.logAudit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkRevoked, auditdom.ResourceTypeEdgeLink, l.ID.String()).
			WithResourceName(l.Name).WithMessage("An edge sensor link was revoked; data already ingested stays").
			WithMetadata("status", string(l.Status)))
		v := s.view(l)
		return &v, nil
	}
	return nil, edgelink.ErrStale
}

// dropOpenJob cancels a relay job the link no longer owns and removes what
// the relay spooled for it (best effort: the link no longer points at it, so
// nothing is applied either way).
func (s *Service) dropOpenJob(ctx context.Context, tenantID shared.ID, cmdID *shared.ID) {
	if cmdID == nil {
		return
	}
	if cmd, err := s.commands.GetByTenantAndID(ctx, tenantID, *cmdID); err == nil && cmd != nil {
		switch cmd.Status {
		case command.CommandStatusPending, command.CommandStatusAcknowledged, command.CommandStatusRunning:
			cmd.Cancel()
			if err := s.commands.Update(ctx, cmd); err != nil {
				s.log.Warn("edge relay job not canceled", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
			}
		}
	}
	if err := s.links.DeleteObjects(ctx, tenantID, *cmdID); err != nil {
		s.log.Warn("edge sync objects not removed", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}

// wipe ends a link at once: keys and pending objects are forgotten and no
// job is scheduled again.
func (s *Service) wipe(l *edgelink.Link, now time.Time) {
	l.WipeKeys()
	l.Status, l.RevokedAt, l.NextSyncAt = edgelink.StatusRevoked, &now, nil
}

func (s *Service) logAudit(ctx context.Context, actx auditapp.AuditContext, e auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, actx, e); err != nil {
		s.log.Warn("edge link audit not recorded", "action", string(e.Action), "error", logger.SanitizeError(err))
	}
}

func systemAudit(tenantID shared.ID) auditapp.AuditContext {
	return auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: "system"}
}

// SetNotifier wires the organization alerts (refused objects).
func (s *Service) SetNotifier(n Notifier) { s.notify = n }
