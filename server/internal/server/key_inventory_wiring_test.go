package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	contentpackdom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The inventory answer carries no secret: not the encryption key (in any
// encoding), not the fingerprint, session, OAuth state, pepper or content
// signing secrets, and not the sensor CA's private key that shares its file
// with the certificate.
func TestKeyInventoryCarriesNoSecret(t *testing.T) {
	encRaw := make([]byte, 32)
	_, _ = rand.Read(encRaw)
	contentRaw := make([]byte, 32)
	_, _ = rand.Read(contentRaw)
	encHex, contentHex := hex.EncodeToString(encRaw), hex.EncodeToString(contentRaw)

	caDir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ca"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(5 * 365 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kder, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	caFile := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM...)
	if err := os.WriteFile(filepath.Join(caDir, "sensor-ca.pem"), caFile, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.App.Env = "production"
	cfg.Encryption.Key = encHex
	cfg.Encryption.FingerprintKey = "fingerprint-secret-value-0123456789abcdef"
	cfg.Encryption.ContentSigningKey = contentHex
	cfg.Auth.JWTSecret = "session-secret-value-0123456789abcdef"
	cfg.OAuth.StateSecret = "oauth-state-secret-value-0123456789"
	cfg.SensorConfig.KeyPepper = "sensor-pepper-secret-value-0123456789"
	cfg.SensorConfig.TransportV3.CADir = caDir

	signer, err := contentpackdom.NewSigner(contentRaw)
	if err != nil {
		t.Fatal(err)
	}
	svc := &Services{ContentSigner: signer}
	inv := newKeyInventory(cfg, svc, nil, nil, nil).Build(context.Background())
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)

	for name, secret := range map[string]string{
		"encryption key (hex)":    encHex,
		"encryption key (base64)": base64.StdEncoding.EncodeToString(encRaw),
		"content key (hex)":       contentHex,
		"fingerprint key":         cfg.Encryption.FingerprintKey,
		"session secret":          cfg.Auth.JWTSecret,
		"oauth state secret":      cfg.OAuth.StateSecret,
		"sensor pepper":           cfg.SensorConfig.KeyPepper,
		"private key header":      "PRIVATE KEY",
		"CA key body":             string(keyPEM[40:90]),
		"CA directory":            caDir,
	} {
		if strings.Contains(body, secret) {
			t.Errorf("%s found in the inventory", name)
		}
	}
	// The public facts are there.
	for _, want := range []string{`"sensor_ca"`, `"content_signing_key"`, `"ECDSA P-256"`, `"never_rotate":true`} {
		if !strings.Contains(body, want) {
			t.Errorf("inventory lacks %s: %s", want, body)
		}
	}
}

func TestSummarizeSAMLCertificates(t *testing.T) {
	now := time.Now().UTC()
	mk := func(notAfter time.Time) string {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
			NotBefore: notAfter.Add(-400 * 24 * time.Hour), NotAfter: notAfter}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	pages := [][]string{
		{mk(now.Add(-24 * time.Hour)), mk(now.Add(10 * 24 * time.Hour))},
		{mk(now.Add(200 * 24 * time.Hour)), "not a certificate"},
	}
	calls := 0
	sum, err := summarizeSAMLCertificates(context.Background(), now, func(context.Context, shared.ID) ([]string, shared.ID, error) {
		calls++
		if calls > len(pages) {
			return nil, shared.ID{}, nil
		}
		return pages[calls-1], shared.NewID(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Certificates != 3 || sum.Expired != 1 || sum.ExpiringSoon != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if d := sum.Nearest.Sub(now.Add(10 * 24 * time.Hour)); d > time.Second || d < -time.Second {
		t.Fatalf("nearest = %s", sum.Nearest)
	}
}
