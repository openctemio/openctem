package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A CA file whose only certificate is excluded must not stop the API.
func TestNewPlatformCASource_EverythingExcluded(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "built-in root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "openctem-root-ca.crt")
	sum := sha256.Sum256(der)
	for name, data := range map[string][]byte{
		path: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		filepath.Join(dir, sensor.PlatformCAExcludeFile): []byte(hex.EncodeToString(sum[:]) + "\n"),
	} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{}
	cfg.SensorConfig.CACertFile = path

	src := newPlatformCASource(cfg, logger.NewNop())
	if ca, err := src.Get(); ca != nil || err != nil {
		t.Fatalf("got %v, %v; want no platform CA", ca, err)
	}
}
