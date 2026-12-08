// Package keyinventory lists the keys, certificates and signature roots of
// this installation for the platform console's "Keys and trust" page:
// what each one is for, where it comes from, its public identifier and when
// it expires. Design: docs/architecture/keys-and-trust.md.
//
// The inventory is read-only and never carries key material. It is built
// from facts only: whether a secret is set and where from (never its value),
// public keys and their ids, and certificates read without their private
// key blocks. The wiring hands it booleans and public data, so a secret
// never enters this package.
package keyinventory

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/jobsign"
)

// Status is an entry's state.
type Status string

const (
	StatusHealthy     Status = "healthy"
	StatusExpiresSoon Status = "expires_soon"
	StatusExpired     Status = "expired"
	// StatusUnknown: not set up here, or its expiry could not be read.
	StatusUnknown Status = "unknown"
)

// Source is where a key comes from.
type Source string

const (
	// SourceGenerated: created by the installation itself.
	SourceGenerated Source = "generated"
	// SourceEnvironment: set in the server configuration.
	SourceEnvironment Source = "environment"
	// SourceConsole: entered in a console (organization sign-in settings).
	SourceConsole Source = "console"
	// SourceDerived: derived from the encryption key.
	SourceDerived Source = "derived"
)

// Kind is what an entry is.
type Kind string

const (
	KindSecret      Kind = "secret"
	KindSigningKey  Kind = "signing_key"
	KindRoot        Kind = "signature_root"
	KindCA          Kind = "certificate_authority"
	KindCertificate Kind = "certificate"
)

// Group places an entry on the page.
type Group string

const (
	GroupInstallation Group = "installation"
	GroupSensors      Group = "sensors"
	GroupSignIn       Group = "sign_in"
)

// Algorithm names shown for keys that are not certificates.
const (
	algHMAC    = "HMAC-SHA256"
	algEd25519 = "Ed25519"
)

// Warning windows: a certificate or root is "expires soon" inside them.
const (
	CertificateWarnWithin = 30 * 24 * time.Hour
	// KeySetWarnWithin is shorter: a job-signing key set is valid at most 30
	// days, so a 30-day window would flag every healthy one.
	KeySetWarnWithin = 7 * 24 * time.Hour
)

// FollowedBy counts what pins or trusts an entry.
type FollowedBy struct {
	Sensors       int64 `json:"sensors"`
	SensorsOnline int64 `json:"sensors_online"`
}

// Entry is one key, certificate or signature root. Every field is public
// information.
type Entry struct {
	// ID is stable across releases; the console translates by it.
	ID    string `json:"id"`
	Group Group  `json:"group"`
	// Purpose is the plain-words English description.
	Purpose   string `json:"purpose"`
	Kind      Kind   `json:"kind"`
	Algorithm string `json:"algorithm,omitempty"`
	// KeyIDs are public key ids (hashes of public keys), newest first.
	KeyIDs []string `json:"key_ids,omitempty"`
	// Fingerprint is the SHA-256 of a public key or a certificate (public).
	Fingerprint string `json:"fingerprint,omitempty"`
	Source      Source `json:"source"`
	// Setting is the server setting that sets or overrides it, when one does.
	Setting    string     `json:"setting,omitempty"`
	Configured bool       `json:"configured"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	Status     Status     `json:"status"`
	// NeverRotate marks a key whose change would make stored data unreadable
	// or unrecognizable; the console shows a lock and the reason.
	NeverRotate bool `json:"never_rotate"`
	// Count is how many items an aggregate entry stands for (one key per
	// organization, the organizations' sign-in certificates).
	Count      *int64      `json:"count,omitempty"`
	FollowedBy *FollowedBy `json:"followed_by,omitempty"`
}

// Inventory is the page's data.
type Inventory struct {
	GeneratedAt time.Time `json:"generated_at"`
	Items       []Entry   `json:"items"`
}

// SecretFacts says whether each installation secret is set and where it
// comes from. Booleans only: the values never reach this package.
type SecretFacts struct {
	EncryptionKey  bool
	FingerprintKey bool
	// FingerprintFromEncryptionKey: development without FINGERPRINT_KEY
	// keys fingerprints from the encryption key.
	FingerprintFromEncryptionKey bool
	SessionKeySet                bool
	SessionKeyDerived            bool
	OAuthStateSet                bool
	OAuthStateDerived            bool
	SensorPepperFromEnvironment  bool
	TemplateKeyFromEnvironment   bool
	ContentKeyFromEnvironment    bool
	TemplateKeyConfigured        bool
	ContentKeyConfigured         bool
	PairingConfigured            bool
}

// SAMLSummary aggregates the organizations' SAML signing certificates.
type SAMLSummary struct {
	Certificates int64
	Expired      int64
	ExpiringSoon int64
	// Nearest is the earliest expiry among certificates still valid, else
	// the latest expired one; zero without certificates.
	Nearest time.Time
}

// Config is the inventory's static input.
type Config struct {
	Secrets SecretFacts
	// SensorCAFile holds the sensor CA certificate (and, when generated, its
	// key: key blocks are skipped unread).
	SensorCAFile            string
	SensorCAFromEnvironment bool
	// JobsSigned: a job signer is configured (SIGNER_SOCKET).
	JobsSigned bool
}

// Deps are the live sources; each may be nil.
type Deps struct {
	Now func() time.Time
	// Sensors counts registered and online sensors.
	Sensors func(ctx context.Context) (total, online int64, err error)
	// SignerKeys and SignerKeySet read the job signer (cached by its client).
	SignerKeys   func(ctx context.Context) []jobsign.PublicKey
	SignerKeySet func(ctx context.Context) *jobsign.KeySet
	// PairingKey is the public key sensors pin at pairing.
	PairingKey func() ed25519.PublicKey
	// ContentKey is the platform content-signing public key and its id.
	ContentKey func() (ed25519.PublicKey, string, error)
	// PlatformCA is the platform's private CA bundle (certificates only).
	PlatformCA func() ([]CertInfo, bool, error)
	// SAML aggregates the organizations' SAML signing certificates.
	SAML func(ctx context.Context) (SAMLSummary, error)
}

// CertInfo is a certificate's public facts.
type CertInfo struct {
	SHA256    string
	Root      bool
	NotBefore time.Time
	NotAfter  time.Time
	Algorithm string
}

// Service builds the inventory.
type Service struct {
	cfg  Config
	deps Deps
}

// New returns the service.
func New(cfg Config, deps Deps) *Service {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &Service{cfg: cfg, deps: deps}
}

// ComputeStatus is the status of something that expires at expiresAt
// (nil: it does not expire). Not configured, or an expiry that could not be
// read (known false), is unknown.
func ComputeStatus(now time.Time, configured, known bool, expiresAt *time.Time, warnWithin time.Duration) Status {
	switch {
	case !configured || !known:
		return StatusUnknown
	case expiresAt == nil:
		return StatusHealthy
	case !now.Before(*expiresAt):
		return StatusExpired
	case expiresAt.Sub(now) <= warnWithin:
		return StatusExpiresSoon
	default:
		return StatusHealthy
	}
}

// Build returns the inventory.
func (s *Service) Build(ctx context.Context) Inventory {
	now := s.deps.Now().UTC()
	var follow *FollowedBy
	if s.deps.Sensors != nil {
		if total, online, err := s.deps.Sensors(ctx); err == nil {
			follow = &FollowedBy{Sensors: total, SensorsOnline: online}
		}
	}
	items := make([]Entry, 0, 20)
	items = append(items, s.installation(now)...)
	items = append(items, s.sensorTrust(ctx, now, follow)...)
	items = append(items, s.signIn(ctx, now)...)
	return Inventory{GeneratedAt: now, Items: items}
}

func secretSource(fromEnv bool) Source {
	if fromEnv {
		return SourceEnvironment
	}
	return SourceDerived
}

func healthy(configured bool) Status {
	if configured {
		return StatusHealthy
	}
	return StatusUnknown
}

// installation lists the secrets the API holds. None has a public form, so
// none carries a fingerprint: even a hash of a secret is not shown.
func (s *Service) installation(_ time.Time) []Entry {
	f := s.cfg.Secrets
	enc := f.EncryptionKey
	fpSource, fpSet := SourceEnvironment, f.FingerprintKey
	if !f.FingerprintKey && f.FingerprintFromEncryptionKey && enc {
		fpSource, fpSet = SourceDerived, true
	}
	return []Entry{
		{
			ID: "encryption_key", Group: GroupInstallation, Kind: KindSecret, Algorithm: "AES-256-GCM",
			Purpose: "Encrypts stored secrets (integration credentials, sign-in provider secrets, two-factor secrets) and is the source of the derived keys below",
			Source:  SourceEnvironment, Setting: "APP_ENCRYPTION_KEY",
			Configured: enc, Status: healthy(enc), NeverRotate: true,
		},
		{
			ID: "fingerprint_key", Group: GroupInstallation, Kind: KindSecret, Algorithm: algHMAC,
			Purpose: "Recognizes the same secret finding across scans",
			Source:  fpSource, Setting: "FINGERPRINT_KEY",
			Configured: fpSet, Status: healthy(fpSet), NeverRotate: true,
		},
		{
			ID: "credential_fingerprint_key", Group: GroupInstallation, Kind: KindSecret, Algorithm: algHMAC,
			Purpose: "Recognizes the same leaked credential, one key per organization",
			Source:  SourceDerived, Configured: enc, Status: healthy(enc), NeverRotate: true,
		},
		{
			ID: "session_key", Group: GroupInstallation, Kind: KindSecret, Algorithm: algHMAC,
			Purpose: "Signs sign-in sessions",
			Source:  secretSource(f.SessionKeySet && !f.SessionKeyDerived), Setting: "AUTH_JWT_SECRET",
			Configured: f.SessionKeySet, Status: healthy(f.SessionKeySet),
		},
		{
			ID: "oauth_state_key", Group: GroupInstallation, Kind: KindSecret, Algorithm: algHMAC,
			Purpose: "Protects the return step of social sign-in",
			Source:  secretSource(f.OAuthStateSet && !f.OAuthStateDerived), Setting: "OAUTH_STATE_SECRET",
			Configured: f.OAuthStateSet, Status: healthy(f.OAuthStateSet),
		},
		{
			ID: "token_pepper", Group: GroupInstallation, Kind: KindSecret, Algorithm: algHMAC,
			Purpose: "Protects stored API keys, SCIM tokens and AI application tokens",
			Source:  SourceDerived, Configured: enc, Status: healthy(enc),
		},
		{
			ID: "sensor_key_pepper", Group: GroupInstallation, Kind: KindSecret, Algorithm: algHMAC,
			Purpose: "Protects stored sensor keys and pairing codes",
			Source:  secretSource(f.SensorPepperFromEnvironment), Setting: "SENSOR_KEY_PEPPER",
			Configured: enc || f.SensorPepperFromEnvironment, Status: healthy(enc || f.SensorPepperFromEnvironment),
		},
		{
			ID: "ingest_sealing_key", Group: GroupInstallation, Kind: KindSecret, Algorithm: "AES-256-GCM",
			Purpose: "Seals uploaded scan reports until they are imported, one key per organization",
			Source:  SourceDerived, Configured: enc, Status: healthy(enc),
		},
	}
}

func (s *Service) sensorTrust(ctx context.Context, now time.Time, follow *FollowedBy) []Entry {
	f := s.cfg.Secrets
	out := make([]Entry, 0, 7)
	out = append(out, s.jobSigner(ctx, now, follow)...)
	out = append(out, s.sensorCA(now, follow))

	pairing := Entry{
		ID: "sensor_pairing_key", Group: GroupSensors, Kind: KindSigningKey, Algorithm: algEd25519,
		Purpose: "Signs the pairing answer every sensor checks and keeps when it is paired",
		Source:  SourceDerived, Configured: f.PairingConfigured, FollowedBy: follow,
	}
	if s.deps.PairingKey != nil && f.PairingConfigured {
		if pub := s.deps.PairingKey(); len(pub) == ed25519.PublicKeySize {
			pairing.Fingerprint = sha256Hex(pub)
		}
	}
	pairing.Status = healthy(pairing.Configured)
	out = append(out, pairing)

	content := Entry{
		ID: "content_signing_key", Group: GroupSensors, Kind: KindSigningKey, Algorithm: algEd25519,
		Purpose: "Signs content packs sent to sensors (one platform key, one key per organization); sensors keep it from pairing",
		Source:  secretSource(f.ContentKeyFromEnvironment), Setting: "APP_CONTENT_SIGNING_KEY",
		Configured: f.ContentKeyConfigured, FollowedBy: follow,
	}
	if s.deps.ContentKey != nil && f.ContentKeyConfigured {
		if pub, id, err := s.deps.ContentKey(); err == nil {
			content.KeyIDs = []string{id}
			content.Fingerprint = sha256Hex(pub)
		}
	}
	content.Status = healthy(content.Configured)
	templates := Entry{
		ID: "template_signing_keys", Group: GroupSensors, Kind: KindSigningKey, Algorithm: algEd25519,
		Purpose: "Signs custom scan templates, one key per organization",
		Source:  secretSource(f.TemplateKeyFromEnvironment), Setting: "APP_TEMPLATE_SIGNING_KEY",
		Configured: f.TemplateKeyConfigured, Status: healthy(f.TemplateKeyConfigured),
	}
	return append(out, content, templates, s.platformCA(now, follow))
}

// jobSigner lists the online job-signing keys and, when the signer serves a
// key set, the root that signs it.
func (s *Service) jobSigner(ctx context.Context, now time.Time, follow *FollowedBy) []Entry {
	key := Entry{
		ID: "job_signing_key", Group: GroupSensors, Kind: KindSigningKey, Algorithm: algEd25519,
		Purpose: "Signs every job sent to sensors",
		Source:  SourceGenerated, Setting: "SIGNER_SOCKET", Configured: s.cfg.JobsSigned, FollowedBy: follow,
	}
	known := false
	if s.cfg.JobsSigned && s.deps.SignerKeys != nil {
		keys := s.deps.SignerKeys(ctx)
		for _, k := range keys {
			key.KeyIDs = append(key.KeyIDs, k.KeyID)
			if k.Algorithm != "" {
				key.Algorithm = k.Algorithm
			}
		}
		known = len(keys) > 0
	}
	key.Status = ComputeStatus(now, key.Configured, known, nil, 0)
	out := make([]Entry, 0, 2)
	out = append(out, key)

	if !s.cfg.JobsSigned || s.deps.SignerKeySet == nil {
		return out
	}
	ks := s.deps.SignerKeySet(ctx)
	if ks == nil {
		return out
	}
	root := Entry{
		ID: "job_signing_root", Group: GroupSensors, Kind: KindRoot, Algorithm: algEd25519,
		Purpose: "Signs the list of job-signing keys sensors accept",
		Source:  SourceGenerated, Configured: true, FollowedBy: follow,
	}
	if ks.RootKeyID != "" {
		root.KeyIDs = []string{ks.RootKeyID}
	}
	if !ks.IssuedAt.IsZero() {
		t := ks.IssuedAt.UTC()
		root.CreatedAt = &t
	}
	var exp *time.Time
	if !ks.NotAfter.IsZero() {
		t := ks.NotAfter.UTC()
		exp = &t
	}
	root.ExpiresAt = exp
	root.Status = ComputeStatus(now, true, exp != nil, exp, KeySetWarnWithin)
	return append(out, root)
}

func (s *Service) sensorCA(now time.Time, follow *FollowedBy) Entry {
	e := Entry{
		ID: "sensor_ca", Group: GroupSensors, Kind: KindCA,
		Purpose: "Issues the certificates sensors connect with, and the server certificate of the sensor connection",
		Source:  SourceGenerated, Configured: s.cfg.SensorCAFile != "", FollowedBy: follow,
	}
	if s.cfg.SensorCAFromEnvironment {
		e.Source, e.Setting = SourceEnvironment, "SENSOR_MTLS_CA_CERT_FILE"
	}
	known := false
	if e.Configured {
		if ci, ok := ReadCertificateFile(s.cfg.SensorCAFile); ok {
			known = true
			e.Algorithm, e.Fingerprint = ci.Algorithm, ci.SHA256
			nb, na := ci.NotBefore, ci.NotAfter
			e.CreatedAt, e.ExpiresAt = &nb, &na
		}
	}
	e.Status = ComputeStatus(now, e.Configured, known, e.ExpiresAt, CertificateWarnWithin)
	return e
}

func (s *Service) platformCA(now time.Time, follow *FollowedBy) Entry {
	e := Entry{
		ID: "platform_ca", Group: GroupSensors, Kind: KindCA,
		Purpose: "Private certificate authority of the platform's own address; sensors keep its fingerprint",
		Source:  SourceGenerated, Setting: "PLATFORM_CA_CERT_FILE", FollowedBy: follow,
	}
	known := false
	if s.deps.PlatformCA != nil {
		certs, configured, err := s.deps.PlatformCA()
		e.Configured = configured
		if err == nil && len(certs) > 0 {
			pick := pickCert(certs, now)
			known = true
			e.Algorithm, e.Fingerprint = pick.Algorithm, pick.SHA256
			na := pick.NotAfter.UTC()
			e.ExpiresAt = &na
			if !pick.NotBefore.IsZero() {
				nb := pick.NotBefore.UTC()
				e.CreatedAt = &nb
			}
			if n := int64(len(certs)); n > 1 {
				e.Count = &n
			}
		}
	}
	e.Status = ComputeStatus(now, e.Configured, known, e.ExpiresAt, CertificateWarnWithin)
	return e
}

// pickCert is the certificate whose expiry matters: the root (else any
// certificate) still valid that expires first, else the one that expired
// last.
func pickCert(certs []CertInfo, now time.Time) CertInfo {
	var best, latest *CertInfo
	for i := range certs {
		c := &certs[i]
		if latest == nil || c.NotAfter.After(latest.NotAfter) {
			latest = c
		}
		if !c.NotAfter.After(now) {
			continue
		}
		if best == nil || (c.Root && !best.Root) || (c.Root == best.Root && c.NotAfter.Before(best.NotAfter)) {
			best = c
		}
	}
	if best != nil {
		return *best
	}
	return *latest
}

func (s *Service) signIn(ctx context.Context, now time.Time) []Entry {
	e := Entry{
		ID: "saml_certificates", Group: GroupSignIn, Kind: KindCertificate,
		Purpose: "Organizations' SAML identity provider certificates that sign-in answers are checked with",
		Source:  SourceConsole,
	}
	if s.deps.SAML == nil {
		e.Status = StatusUnknown
		return []Entry{e}
	}
	sum, err := s.deps.SAML(ctx)
	if err != nil {
		e.Status = StatusUnknown
		return []Entry{e}
	}
	n := sum.Certificates
	e.Count = &n
	e.Configured = n > 0
	if n == 0 {
		e.Status = StatusUnknown
		return []Entry{e}
	}
	if !sum.Nearest.IsZero() {
		t := sum.Nearest.UTC()
		e.ExpiresAt = &t
	}
	e.Status = ComputeStatus(now, true, e.ExpiresAt != nil, e.ExpiresAt, CertificateWarnWithin)
	// The aggregate is as bad as its worst certificate.
	switch {
	case sum.Expired > 0:
		e.Status = StatusExpired
	case sum.ExpiringSoon > 0 && e.Status == StatusHealthy:
		e.Status = StatusExpiresSoon
	}
	return []Entry{e}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

// maxCertFileBytes bounds a certificate file read.
const maxCertFileBytes = 256 << 10

// ReadCertificateFile returns the public facts of the first CERTIFICATE
// block of a PEM file. Other blocks (a private key kept in the same file)
// are skipped without being parsed or kept.
func ReadCertificateFile(path string) (CertInfo, bool) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCertFileBytes {
		return CertInfo{}, false
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-configured certificate path
	if err != nil {
		return CertInfo{}, false
	}
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			return CertInfo{}, false
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return CertInfo{}, false
		}
		return CertFacts(cert), true
	}
}

// CertFacts are a certificate's public facts.
func CertFacts(cert *x509.Certificate) CertInfo {
	sum := sha256.Sum256(cert.Raw)
	return CertInfo{
		SHA256:    colonHex(sum[:]),
		Root:      cert.IsCA && cert.CheckSignatureFrom(cert) == nil,
		NotBefore: cert.NotBefore.UTC(),
		NotAfter:  cert.NotAfter.UTC(),
		Algorithm: publicKeyAlgorithm(cert),
	}
}

func publicKeyAlgorithm(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return algEd25519
	default:
		return cert.PublicKeyAlgorithm.String()
	}
}

func colonHex(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(parts, ":")
}
