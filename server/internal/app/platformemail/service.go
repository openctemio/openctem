// Package platformemail is the platform's own e-mail (SMTP) settings, set by a
// platform administrator in the admin console (Settings > E-mail) instead of
// SMTP_* environment variables. Organizations may still send through their
// own e-mail integration; this is the default.
//
// The SMTP password is encrypted at rest with APP_ENCRYPTION_KEY and is
// write-only: reads say whether one is set, never what it is.
//
// Design: docs/rfcs/RFC-079-console-platform-settings.md.
package platformemail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	emaildom "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SettingKey is the platform_settings key.
const SettingKey = "email.smtp"

// ActionChanged is the admin audit action of a change.
const ActionChanged = "platform.email_settings_changed"

// cacheTTL bounds how long a replica serves settings it read; a change made
// on another replica applies here within this time.
const cacheTTL = 15 * time.Second

// Errors of the service.
var (
	ErrNoActor   = errors.New("e-mail settings change needs an administrator")
	ErrInvalid   = errors.New("invalid e-mail settings")
	ErrNoAddress = errors.New("the administrator has no e-mail address")
)

// stored is the JSON kept in platform_settings. PasswordEncrypted never leaves
// the service.
type stored struct {
	Enabled           bool   `json:"enabled"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Username          string `json:"username,omitempty"`
	PasswordEncrypted string `json:"password_encrypted,omitempty"`
	From              string `json:"from"`
	FromName          string `json:"from_name,omitempty"`
	StartTLS          bool   `json:"starttls"`
	// CAPEM is the PEM bundle of the internal CA the relay's certificate is
	// verified against (public certificates only); empty = the system roots.
	// Write-only: reads say only whether one is set and its fingerprint.
	CAPEM string `json:"ca_pem,omitempty"`
	CAFP  string `json:"ca_fp,omitempty"`
	// AppliedRelay is the relay (host, port, security, username) last saved while
	// turned on: a later enabled save with another relay needs a second
	// super admin. Turning e-mail off keeps it.
	AppliedRelay string `json:"applied_relay,omitempty"`
	// OffSince is when e-mail was turned off; nil while it is on, and when it
	// was never on.
	OffSince *time.Time `json:"off_since,omitempty"`
}

// Settings is what an administrator sees: everything but the password.
type Settings struct {
	Enabled     bool
	Host        string
	Port        int
	Username    string
	PasswordSet bool
	From        string
	FromName    string
	StartTLS    bool
	// CASet says an internal CA bundle is stored; CAFingerprint identifies it.
	CASet         bool
	CAFingerprint string
	Version       int
	UpdatedAt     time.Time
}

// Input is a change. Password: nil keeps the stored one; "" clears it; any
// other value replaces it.
type Input struct {
	Enabled  bool
	Host     string
	Port     int
	Username string
	Password *string
	From     string
	FromName string
	StartTLS bool
	// CAPEM: nil keeps the stored internal CA bundle; "" removes it (system
	// roots again); any other value replaces it. Certificates only.
	CAPEM *string
}

// hostRE: a DNS name or an IP literal, no scheme, port, path or spaces.
var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?$|^\[?[0-9A-Fa-f:.]+\]?$`)

// trimmed is in with surrounding spaces removed, as Update stores it.
func (in Input) trimmed() Input {
	in.Host, in.From, in.Username, in.FromName = strings.TrimSpace(in.Host), strings.TrimSpace(in.From), strings.TrimSpace(in.Username), strings.TrimSpace(in.FromName)
	return in
}

// errCAInvalid is what a person reads when the CA bundle does not parse: a
// fixed sentence naming the limits, never the parser's own text.
var errCAInvalid = fmt.Errorf("%w: the CA certificate must be PEM text holding up to %d CERTIFICATE blocks and at most %d KB",
	ErrInvalid, emaildom.MaxCACertificates, emaildom.MaxCABundleBytes/1024)

func (in Input) validate() error {
	if !in.Enabled {
		return nil
	}
	if !hostRE.MatchString(strings.TrimSpace(in.Host)) || len(in.Host) > 253 {
		return fmt.Errorf("%w: host must be a host name or IP address", ErrInvalid)
	}
	if in.Port < 1 || in.Port > 65535 {
		return fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalid)
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(in.From))
	if err != nil || addr.Name != "" || len(in.From) > 254 {
		return fmt.Errorf("%w: from must be an e-mail address", ErrInvalid)
	}
	if len(in.Username) > 254 || len(in.FromName) > 128 || strings.ContainsAny(in.FromName, "\r\n") {
		return fmt.Errorf("%w: username or sender name too long or not one line", ErrInvalid)
	}
	if in.Password != nil && len(*in.Password) > 1024 {
		return fmt.Errorf("%w: password too long", ErrInvalid)
	}
	if in.CAPEM != nil && strings.TrimSpace(*in.CAPEM) != "" {
		if _, _, err := emaildom.ParseCABundle(*in.CAPEM); err != nil {
			return errCAInvalid
		}
	}
	return nil
}

// Service reads and changes the platform e-mail settings and sends through
// them.
type Service struct {
	repo      platformsetting.Repository
	encryptor crypto.Encryptor
	audit     admin.AuditLogRepository
	log       *logger.Logger
	now       func() time.Time

	mu        sync.Mutex
	cached    *stored
	version   int
	updatedAt time.Time
	cachedAt  time.Time
}

// NewService creates the service. audit may be nil (tools, tests).
func NewService(repo platformsetting.Repository, encryptor crypto.Encryptor, audit admin.AuditLogRepository, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: repo, encryptor: encryptor, audit: audit, log: log.With("service", "platform_email"), now: time.Now}
}

// load returns the stored settings (cached for cacheTTL); nothing stored is
// the zero value (e-mail off).
func (s *Service) load(ctx context.Context) (stored, int, time.Time, error) {
	s.mu.Lock()
	if s.cached != nil && s.now().Sub(s.cachedAt) < cacheTTL {
		st, v, at := *s.cached, s.version, s.updatedAt
		s.mu.Unlock()
		return st, v, at, nil
	}
	s.mu.Unlock()

	row, err := s.repo.Get(ctx, SettingKey)
	if err != nil {
		if errors.Is(err, platformsetting.ErrNotFound) {
			s.remember(stored{}, 0, time.Time{})
			return stored{}, 0, time.Time{}, nil
		}
		return stored{}, 0, time.Time{}, err
	}
	var st stored
	if err := json.Unmarshal(row.Value, &st); err != nil {
		return stored{}, 0, time.Time{}, fmt.Errorf("decode e-mail settings: %w", err)
	}
	s.remember(st, row.Version, row.UpdatedAt)
	return st, row.Version, row.UpdatedAt, nil
}

func (s *Service) remember(st stored, version int, updatedAt time.Time) {
	s.mu.Lock()
	s.cached, s.version, s.updatedAt, s.cachedAt = &st, version, updatedAt, s.now()
	s.mu.Unlock()
}

// Get returns the settings without the password.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	st, v, at, err := s.load(ctx)
	if err != nil {
		return Settings{}, err
	}
	return Settings{
		Enabled: st.Enabled, Host: st.Host, Port: st.Port, Username: st.Username,
		PasswordSet: st.PasswordEncrypted != "", From: st.From, FromName: st.FromName,
		StartTLS: st.StartTLS, CASet: st.CAPEM != "", CAFingerprint: st.CAFP, Version: v, UpdatedAt: at,
	}, nil
}

// Update replaces the settings. The caller has checked the actor's role and a
// fresh authenticator code. expectedVersion is the version read (0 when
// nothing was stored). Audited (critical) without the password.
func (s *Service) Update(ctx context.Context, actor *admin.AdminUser, in Input, expectedVersion int, ip, userAgent string) (Settings, error) {
	if actor == nil {
		return Settings{}, ErrNoActor
	}
	in = in.trimmed()
	if err := in.validate(); err != nil {
		return Settings{}, err
	}
	prev, _, _, err := s.loadFresh(ctx)
	if err != nil {
		return Settings{}, err
	}
	next := stored{Enabled: in.Enabled, Host: in.Host, Port: in.Port, Username: in.Username,
		From: in.From, FromName: in.FromName, StartTLS: in.StartTLS, PasswordEncrypted: prev.PasswordEncrypted,
		AppliedRelay: prev.AppliedRelay, CAPEM: prev.CAPEM, CAFP: prev.CAFP}
	caChanged := false
	if in.CAPEM != nil {
		caChanged = true
		next.CAPEM, next.CAFP = "", ""
		if t := strings.TrimSpace(*in.CAPEM); t != "" {
			// validate() parsed it; the fingerprint is derived here, never taken from the client.
			_, fp, err := emaildom.ParseCABundle(t)
			if err != nil {
				return Settings{}, errCAInvalid
			}
			next.CAPEM, next.CAFP = t, fp
		}
	}
	if next.Enabled {
		next.AppliedRelay = admin.PlatformEmailRelayTargetCA(next.Host, next.Port, next.StartTLS, next.Username, next.CAFP)
	}
	credentialChanged := false
	if in.Password != nil {
		credentialChanged = true
		next.PasswordEncrypted = ""
		if *in.Password != "" {
			enc, err := s.encryptor.EncryptString(*in.Password)
			if err != nil {
				return Settings{}, fmt.Errorf("encrypt SMTP password: %w", err)
			}
			next.PasswordEncrypted = enc
		}
	}
	now := s.now().UTC()
	if !next.Enabled {
		next.OffSince = prev.OffSince
		if prev.Enabled {
			next.OffSince = &now
		}
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return Settings{}, err
	}
	if expectedVersion == 0 {
		by := actor.ID()
		created, err := s.repo.CreateIfAbsent(ctx, SettingKey, platformsetting.State{Value: raw, Source: platformsetting.SourceConsole, UpdatedBy: &by, UpdatedAt: now})
		if err != nil {
			return Settings{}, err
		}
		if !created {
			return Settings{}, platformsetting.ErrVersionConflict
		}
		s.remember(next, 1, now)
	} else {
		st, err := s.repo.Update(ctx, SettingKey, raw, expectedVersion, actor.ID(), now)
		if err != nil {
			return Settings{}, err
		}
		s.remember(next, st.Version, now)
	}
	s.record(ctx, actor, prev, next, credentialChanged, caChanged, ip, userAgent)
	return s.Get(ctx)
}

// TurnedOffWithin reports whether e-mail is off and was turned off less than d
// ago. It is false on an installation that never had e-mail.
func (s *Service) TurnedOffWithin(ctx context.Context, d time.Duration) (bool, error) {
	st, _, _, err := s.loadFresh(ctx)
	if err != nil {
		return false, err
	}
	return !st.Enabled && st.OffSince != nil && s.now().Sub(*st.OffSince) < d, nil
}

// ApprovalNeeded reports whether saving in needs a second super admin, and the
// approval target. It does when the result is turned on and its relay (host,
// port, connection security, SMTP username) differs from the last one applied
// while on: the relay receives every set-password, reset and invitation link,
// and another login is another mailbox owner. Rotating the password of the
// same login, changing the sender, the test send and turning e-mail off need
// none. A change made while off is judged when
// e-mail is turned back on. An invalid input needs none here: saving refuses it.
func (s *Service) ApprovalNeeded(ctx context.Context, in Input) (string, bool) {
	in = in.trimmed()
	if !in.Enabled || in.validate() != nil {
		return "", false
	}
	prev, _, _, err := s.loadFresh(ctx)
	if err != nil {
		// Cannot read what is applied: ask for the approval rather than skip it.
		return targetFor(in, stored{}), true
	}
	target := targetFor(in, prev)
	applied := prev.AppliedRelay
	if applied == "" && prev.Enabled {
		// Saved before the applied relay was kept (or seeded from the environment).
		applied = admin.PlatformEmailRelayTargetCA(prev.Host, prev.Port, prev.StartTLS, prev.Username, prev.CAFP)
	}
	return target, target != applied
}

// targetFor is the approval target of in given what is stored: a CA bundle
// left unchanged keeps the stored fingerprint.
func targetFor(in Input, prev stored) string {
	fp := prev.CAFP
	if in.CAPEM != nil {
		fp = ""
		if t := strings.TrimSpace(*in.CAPEM); t != "" {
			if _, f, err := emaildom.ParseCABundle(t); err == nil {
				fp = f
			}
		}
	}
	return admin.PlatformEmailRelayTargetCA(in.Host, in.Port, in.StartTLS, in.Username, fp)
}

func (s *Service) loadFresh(ctx context.Context) (stored, int, time.Time, error) {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
	return s.load(ctx)
}

func (s *Service) record(ctx context.Context, actor *admin.AdminUser, prev, next stored, credentialChanged, caChanged bool, ip, userAgent string) {
	s.log.Warn("platform e-mail settings changed", "admin_id", actor.ID().String(),
		"enabled", next.Enabled, "host", logger.SanitizeValue(next.Host), "credential_changed", credentialChanged)
	if s.audit == nil {
		return
	}
	entry := admin.NewAuditLogBuilder(actor, ActionChanged).
		Resource("platform_setting", nil, SettingKey).
		Context(ip, userAgent).
		Request("PUT", "/api/v1/admin/settings/email", map[string]any{
			"previous_enabled": prev.Enabled, "previous_host": prev.Host, "previous_from": prev.From,
			"enabled": next.Enabled, "host": next.Host, "port": next.Port, "username": next.Username,
			"from": next.From, "from_name": next.FromName, "starttls": next.StartTLS,
			// Never the value: only that it changed.
			"password_changed": credentialChanged,
			// The CA bundle is public, but only its fingerprint is audited.
			"ca_changed": caChanged, "ca_fingerprint": next.CAFP, "previous_ca_fingerprint": prev.CAFP,
		}).
		Critical().
		Build()
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.audit.Create(actx, entry); err != nil {
		s.log.Error("write admin audit for e-mail settings change", "error", err)
	}
}

// senderConfig returns the SMTP configuration in force, or ok=false when
// e-mail is off, incomplete or the password cannot be decrypted.
func (s *Service) senderConfig(ctx context.Context) (emaildom.Config, bool) {
	st, _, _, err := s.load(ctx)
	if err != nil {
		s.log.Warn("platform e-mail settings unreadable; e-mail off", "error", err)
		return emaildom.Config{}, false
	}
	if !st.Enabled || st.Host == "" || st.Port == 0 || st.From == "" {
		return emaildom.Config{}, false
	}
	password := ""
	if st.PasswordEncrypted != "" {
		p, err := s.encryptor.DecryptString(st.PasswordEncrypted)
		if err != nil {
			// Fail closed: never send with a wrong credential or ciphertext.
			s.log.Error("platform SMTP password does not decrypt (was APP_ENCRYPTION_KEY rotated without rekey?); e-mail off")
			return emaildom.Config{}, false
		}
		password = p
	}
	cfg := emaildom.Config{Host: st.Host, Port: st.Port, User: st.Username, Password: password,
		From: st.From, FromName: st.FromName, TLS: st.StartTLS}
	if st.CAPEM != "" {
		pool, _, err := emaildom.ParseCABundle(st.CAPEM)
		if err != nil {
			// Fail closed: never fall back to other roots for a relay that was set up with its own CA.
			s.log.Error("platform SMTP CA bundle does not parse; e-mail off")
			return emaildom.Config{}, false
		}
		cfg.RootCAs = pool
	}
	return cfg, true
}

// Sender returns an e-mail sender that always uses the settings in force, so a
// change in the console applies without a restart.
func (s *Service) Sender() emaildom.Sender { return &dynamicSender{svc: s} }

type dynamicSender struct{ svc *Service }

func (d *dynamicSender) current(ctx context.Context) (*emaildom.SMTPSender, bool) {
	cfg, ok := d.svc.senderConfig(ctx)
	if !ok {
		return nil, false
	}
	return emaildom.NewSMTPSender(cfg), true
}

func (d *dynamicSender) Send(ctx context.Context, msg *emaildom.Message) error {
	snd, ok := d.current(ctx)
	if !ok {
		return emaildom.ErrNotConfigured
	}
	return snd.Send(ctx, msg)
}

func (d *dynamicSender) SendTemplate(ctx context.Context, to string, t emaildom.Template, data any) error {
	snd, ok := d.current(ctx)
	if !ok {
		return emaildom.ErrNotConfigured
	}
	return snd.SendTemplate(ctx, to, t, data)
}

func (d *dynamicSender) IsConfigured() bool {
	_, ok := d.svc.senderConfig(context.Background())
	return ok
}

// SendTest sends a test message to the acting administrator's own address
// (never to an address the caller chooses, so the endpoint cannot relay mail).
func (s *Service) SendTest(ctx context.Context, actor *admin.AdminUser, appName string) error {
	if actor == nil {
		return ErrNoActor
	}
	to := strings.TrimSpace(actor.Email())
	if to == "" {
		return ErrNoAddress
	}
	return s.Sender().Send(ctx, &emaildom.Message{
		To:      []string{to},
		Subject: appName + ": test e-mail",
		Body:    "This is a test message from the " + appName + " admin console. Platform e-mail is working.",
	})
}

// Seed stores settings when none are stored (the first-start path of
// bootstrap-admin for headless installs). It reports whether it stored them.
func (s *Service) Seed(ctx context.Context, in Input) (bool, error) {
	in.Enabled = true
	if err := in.validate(); err != nil {
		return false, err
	}
	next := stored{Enabled: true, Host: in.Host, Port: in.Port, Username: in.Username, From: in.From, FromName: in.FromName, StartTLS: in.StartTLS}
	if in.CAPEM != nil && strings.TrimSpace(*in.CAPEM) != "" {
		_, fp, err := emaildom.ParseCABundle(*in.CAPEM)
		if err != nil {
			return false, errCAInvalid
		}
		next.CAPEM, next.CAFP = strings.TrimSpace(*in.CAPEM), fp
	}
	if in.Password != nil && *in.Password != "" {
		enc, err := s.encryptor.EncryptString(*in.Password)
		if err != nil {
			return false, fmt.Errorf("encrypt SMTP password: %w", err)
		}
		next.PasswordEncrypted = enc
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	created, err := s.repo.CreateIfAbsent(ctx, SettingKey, platformsetting.State{Value: raw, Source: platformsetting.SourceEnvironment, UpdatedAt: s.now().UTC()})
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
	return created, nil
}
