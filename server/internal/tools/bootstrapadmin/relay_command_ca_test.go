package bootstrapadmin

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

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
)

// The pin of the run command never names a certificate the platform excludes.
func TestCAFingerprint_LeavesOutExcludedCertificates(t *testing.T) {
	root := func(name string) (pemBytes []byte, sum string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(der)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), hex.EncodeToString(s[:])
	}
	builtin, builtinSum := root("built-in root")
	own, ownSum := root("own root")
	dir := t.TempDir()
	path := filepath.Join(dir, "openctem-root-ca.crt")
	list := filepath.Join(dir, sensorapp.PlatformCAExcludeFile)
	write := func(name string, data []byte) {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what, want string) {
		t.Helper()
		got, err := caFingerprint(path)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", what, got, err, want)
		}
	}
	write(path, append(append([]byte{}, builtin...), own...))
	check("no list", builtinSum)
	write(list, []byte(builtinSum+"\n"))
	check("the first certificate is listed", ownSum)
	write(path, builtin)
	check("only the listed certificate", "")
}
