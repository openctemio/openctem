package keyinventory

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/jobsign"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) *time.Time { t := now.Add(d); return &t }

func TestComputeStatus(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name             string
		configured, know bool
		exp              *time.Time
		warn             time.Duration
		want             Status
	}{
		{"not configured", false, true, nil, CertificateWarnWithin, StatusUnknown},
		{"expiry unreadable", true, false, at(400 * day), CertificateWarnWithin, StatusUnknown},
		{"no expiry", true, true, nil, CertificateWarnWithin, StatusHealthy},
		{"far", true, true, at(31 * day), CertificateWarnWithin, StatusHealthy},
		{"inside window", true, true, at(30 * day), CertificateWarnWithin, StatusExpiresSoon},
		{"one second left", true, true, at(time.Second), CertificateWarnWithin, StatusExpiresSoon},
		{"exactly now", true, true, at(0), CertificateWarnWithin, StatusExpired},
		{"past", true, true, at(-day), CertificateWarnWithin, StatusExpired},
		{"key set healthy at 20 days", true, true, at(20 * day), KeySetWarnWithin, StatusHealthy},
		{"key set soon at 6 days", true, true, at(6 * day), KeySetWarnWithin, StatusExpiresSoon},
	}
	for _, c := range cases {
		if got := ComputeStatus(now, c.configured, c.know, c.exp, c.warn); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// writeCA writes a self-signed CA certificate and its private key into one
// PEM file, the way the generated sensor CA is stored.
func writeCA(t *testing.T, notAfter time.Time) (path string, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test sensor CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	// Key first: the reader must skip it unread and still find the certificate.
	raw := append(append([]byte{}, keyPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	path = filepath.Join(t.TempDir(), "sensor-ca.pem")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, keyPEM
}

func byID(t *testing.T, inv Inventory, id string) Entry {
	t.Helper()
	for _, e := range inv.Items {
		if e.ID == id {
			return e
		}
	}
	t.Fatalf("no entry %q", id)
	return Entry{}
}

func TestBuild(t *testing.T) {
	caPath, keyPEM := writeCA(t, now.Add(10*24*time.Hour))
	pairPub, _, _ := ed25519.GenerateKey(rand.Reader)
	contentPub, _, _ := ed25519.GenerateKey(rand.Reader)
	svc := New(Config{
		Secrets: SecretFacts{
			EncryptionKey: true, FingerprintKey: true, SessionKeySet: true, SessionKeyDerived: true,
			OAuthStateSet: true, OAuthStateDerived: true, ContentKeyConfigured: true, TemplateKeyConfigured: true,
			TemplateKeyFromEnvironment: true, PairingConfigured: true,
		},
		SensorCAFile: caPath, JobsSigned: true,
	}, Deps{
		Now:     func() time.Time { return now },
		Sensors: func(context.Context) (int64, int64, error) { return 42, 40, nil },
		SignerKeys: func(context.Context) []jobsign.PublicKey {
			return []jobsign.PublicKey{{KeyID: "job-key-1", Algorithm: "ed25519"}}
		},
		SignerKeySet: func(context.Context) *jobsign.KeySet {
			return &jobsign.KeySet{RootKeyID: "root-1", IssuedAt: now.Add(-24 * time.Hour), NotAfter: now.Add(3 * 24 * time.Hour)}
		},
		PairingKey: func() ed25519.PublicKey { return pairPub },
		ContentKey: func() (ed25519.PublicKey, string, error) { return contentPub, "content-1", nil },
		PlatformCA: func() ([]CertInfo, bool, error) { return nil, false, nil },
		SAML: func(context.Context) (SAMLSummary, error) {
			return SAMLSummary{Certificates: 3, Expired: 1, Nearest: now.Add(90 * 24 * time.Hour)}, nil
		},
	})
	inv := svc.Build(context.Background())

	enc := byID(t, inv, "encryption_key")
	if !enc.NeverRotate || enc.Source != SourceEnvironment || enc.Status != StatusHealthy || enc.Fingerprint != "" {
		t.Errorf("encryption key = %+v", enc)
	}
	if fp := byID(t, inv, "fingerprint_key"); !fp.NeverRotate || fp.Source != SourceEnvironment {
		t.Errorf("fingerprint key = %+v", fp)
	}
	if s := byID(t, inv, "session_key"); s.Source != SourceDerived {
		t.Errorf("derived session key source = %s", s.Source)
	}
	if s := byID(t, inv, "template_signing_keys"); s.Source != SourceEnvironment {
		t.Errorf("template key source = %s", s.Source)
	}
	job := byID(t, inv, "job_signing_key")
	if len(job.KeyIDs) != 1 || job.KeyIDs[0] != "job-key-1" || job.Status != StatusHealthy ||
		job.FollowedBy == nil || job.FollowedBy.Sensors != 42 || job.FollowedBy.SensorsOnline != 40 {
		t.Errorf("job signing key = %+v", job)
	}
	if root := byID(t, inv, "job_signing_root"); root.Status != StatusExpiresSoon || root.KeyIDs[0] != "root-1" {
		t.Errorf("job signing root = %+v", root)
	}
	ca := byID(t, inv, "sensor_ca")
	if ca.Status != StatusExpiresSoon || ca.Algorithm != "ECDSA P-256" || !strings.Contains(ca.Fingerprint, ":") || ca.ExpiresAt == nil {
		t.Errorf("sensor CA = %+v", ca)
	}
	if c := byID(t, inv, "content_signing_key"); c.KeyIDs[0] != "content-1" || !strings.HasPrefix(c.Fingerprint, "SHA256:") {
		t.Errorf("content key = %+v", c)
	}
	if p := byID(t, inv, "platform_ca"); p.Configured || p.Status != StatusUnknown {
		t.Errorf("unset platform CA = %+v", p)
	}
	if s := byID(t, inv, "saml_certificates"); s.Status != StatusExpired || *s.Count != 3 {
		t.Errorf("saml = %+v", s)
	}

	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, leak := range []string{"PRIVATE KEY", string(keyPEM[40:80])} {
		if strings.Contains(body, leak) {
			t.Fatalf("key material in the inventory: %q", leak)
		}
	}
}

func TestBuildWithoutSources(t *testing.T) {
	// Nothing configured, every live source missing or failing: every entry
	// still renders, as unknown, and nothing panics.
	inv := New(Config{JobsSigned: true}, Deps{
		Now:     func() time.Time { return now },
		Sensors: func(context.Context) (int64, int64, error) { return 0, 0, errors.New("db down") },
		SAML:    func(context.Context) (SAMLSummary, error) { return SAMLSummary{}, errors.New("db down") },
	}).Build(context.Background())
	for _, e := range inv.Items {
		if e.Status != StatusUnknown {
			t.Errorf("%s: %s, want unknown", e.ID, e.Status)
		}
		if e.FollowedBy != nil {
			t.Errorf("%s: followers without a count source", e.ID)
		}
	}
	for _, e := range inv.Items {
		if e.ID == "job_signing_root" {
			t.Errorf("a root entry without a key set")
		}
	}
}

func TestPickCert(t *testing.T) {
	certs := []CertInfo{
		{SHA256: "old-root", Root: true, NotAfter: now.Add(-time.Hour)},
		{SHA256: "intermediate", NotAfter: now.Add(24 * time.Hour)},
		{SHA256: "root", Root: true, NotAfter: now.Add(400 * 24 * time.Hour)},
	}
	if got := pickCert(certs, now); got.SHA256 != "root" {
		t.Errorf("picked %s, want the valid root", got.SHA256)
	}
	if got := pickCert(certs[:1], now); got.SHA256 != "old-root" {
		t.Errorf("all expired: picked %s", got.SHA256)
	}
}
