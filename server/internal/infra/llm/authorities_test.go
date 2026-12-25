package llm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// authority returns a certificate that ends at the given time, and its private key.
func authority(t *testing.T, name string, isCA bool, ends time.Time) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: ends.Add(-24 * time.Hour),
		NotAfter: ends, IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

// The authorities of a connection: what is taken, what is refused and how.
func TestAuthorities(t *testing.T) {
	now := time.Now()
	ca, key := authority(t, "Example Root", true, now.Add(time.Hour))
	old, _ := authority(t, "Old Root", true, now.Add(-48*time.Hour))
	leaf, _ := authority(t, "gw.example.com", false, now.Add(time.Hour))

	pool, list, err := ParseAuthorities(ca + old)
	if err != nil || pool == nil || len(list) != 2 {
		t.Fatalf("%v %v", list, err)
	}
	if !strings.Contains(list[0].Name, "Example Root") || list[0].Expired || list[0].ExpiresOn != now.Add(time.Hour).UTC().Format("2006-01-02") || !list[1].Expired {
		t.Errorf("shown as %+v", list)
	}
	if pool, list, err := ParseAuthorities(" \n"); pool != nil || list != nil || err != nil {
		t.Errorf("none: %v %v %v", pool, list, err)
	}
	for name, text := range map[string]string{
		"text": "hello", "of a server": leaf, "authority and text": ca + "hello", "21 of them": strings.Repeat(ca, 21),
		"too long": ca + strings.Repeat("\n", 64<<10) + ca,
	} {
		if _, _, err := ParseAuthorities(text); !errors.Is(err, ErrInvalidProvider) || strings.Contains(err.Error(), "private key") {
			t.Errorf("%s: %v", name, err)
		}
	}
	secret := strings.Split(key, "\n")[1]
	for name, text := range map[string]string{"alone": key, "behind an authority": ca + key, "cut off": key[:60]} {
		_, _, err := ParseAuthorities(text)
		if !errors.Is(err, ErrInvalidProvider) || !strings.Contains(err.Error(), "private key") || strings.Contains(err.Error(), secret) {
			t.Errorf("private key %s: %v", name, err)
		}
	}
}

// Authorities that do not read stop the call of an organization's connection.
func TestAuthorities_OfAnOrganization(t *testing.T) {
	ca, _ := authority(t, "Example Root", true, time.Now().Add(time.Hour))
	s := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, ModelOverride: "m",
		BaseURL: "https://93.184.216.34/v1", CAPEM: ca}
	if _, err := newFactory().CreateProviderForTenant("t", s); err != nil {
		t.Fatal(err)
	}
	s.CAPEM = "no longer a certificate"
	if _, err := newFactory().CreateProviderForTenant("t", s); !errors.Is(err, ErrProviderNotConfigured) {
		t.Errorf("%v", err)
	}
	// An authority opens no address.
	s.CAPEM, s.BaseURL = ca, "https://10.0.0.5/v1"
	if _, err := newFactory().CreateProviderForTenant("t", s); !errors.Is(err, ErrAddressNotAllowed) {
		t.Errorf("%v", err)
	}
}

// A name that does not resolve now is not a wrong setting (RFC 2606: .invalid
// never resolves). Nothing is sent in either case.
func TestFactory_AnAddressThatDoesNotResolveIsAway(t *testing.T) {
	s := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, ModelOverride: "m", BaseURL: "https://ai.invalid/v1"}
	if _, err := newFactory().CreateProviderForTenant("t", s); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrAddressNotAllowed) {
		t.Errorf("does not resolve: %v", err)
	}
	s.BaseURL = "https://127.0.0.1/v1"
	if _, err := newFactory().CreateProviderForTenant("t", s); !errors.Is(err, ErrAddressNotAllowed) || errors.Is(err, ErrUnavailable) {
		t.Errorf("a refused address: %v", err)
	}
}
