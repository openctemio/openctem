package tenantai

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func authority(t *testing.T) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

// An authority is saved, shown by name and day, used by the test, and part of the
// destination of the key.
func TestAuthority_SavedShownAndUsed(t *testing.T) {
	ctx := context.Background()
	h := saved(t)
	ca, key := authority(t)

	_, err := h.svc.Save(ctx, h.tid, Update{CAPEM: sp(ca)}, actx)
	require.ErrorIs(t, err, ErrKeyAgain)
	res, err := h.svc.Test(ctx, h.tid, Update{CAPEM: sp(ca)}, actx)
	require.NoError(t, err)
	assert.Equal(t, TestResult{Code: TestKeyRequired}, res)
	assert.Empty(t, h.b.specs, "nothing was sent")

	before := h.rep.rows[h.id]
	_, err = h.svc.Save(ctx, h.tid, Update{CAPEM: sp(ca + key), APIKey: sp(secret)}, actx)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Contains(t, err.Error(), "private key")
	assert.NotContains(t, err.Error(), strings.Split(key, "\n")[1])
	assert.Equal(t, before, h.rep.rows[h.id])

	v, err := h.svc.Save(ctx, h.tid, Update{CAPEM: sp(ca), APIKey: sp(secret)}, actx)
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(ca), v.CAPEM)
	require.Len(t, v.Authorities, 1)
	assert.Contains(t, v.Authorities[0].Name, "Example Root")
	assert.False(t, v.Authorities[0].Expired)

	_, err = h.svc.Test(ctx, h.tid, Update{}, actx)
	require.NoError(t, err)
	require.Len(t, h.b.specs, 1)
	assert.NotNil(t, h.b.specs[0].Roots)
	assert.False(t, h.b.specs[0].AllowPrivate, "an authority opens no address")

	// None, and a provider with a fixed address, has none; the key was for the other.
	_, err = h.svc.Save(ctx, h.tid, Update{CAPEM: sp("")}, actx)
	require.ErrorIs(t, err, ErrKeyAgain)
	v, err = h.svc.Save(ctx, h.tid, Update{Provider: sp("openai"), APIKey: sp(secret)}, actx)
	require.NoError(t, err)
	assert.Empty(t, v.CAPEM)
	assert.Empty(t, v.Authorities)
}

// Extra headers belong to the authority too.
func TestAuthority_HeadersAgain(t *testing.T) {
	h := newHarness(t, true)
	_, err := h.svc.Save(t.Context(), h.tid, withHeaders(hp("x-gateway-key", gatewayKey)), actx)
	require.NoError(t, err)
	ca, _ := authority(t)
	_, err = h.svc.Save(t.Context(), h.tid, Update{CAPEM: sp(ca), APIKey: sp(secret)}, actx)
	require.ErrorIs(t, err, ErrHeadersAgain)
}
