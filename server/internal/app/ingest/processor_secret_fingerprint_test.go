package ingest

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Ingest stores a secret finding's fingerprint under the server-held key the
// processor was wired with, never under a key derivable from the tenant id;
// unwired, it stores none (RFC-043 §4.2).
func TestSetSecretFields_FingerprintIsKeyedByServerSecret(t *testing.T) {
	const reported = "fake-token-51HxyzABCDEFGHIJKLMNOPQRSTUV1234Qx"
	tenant := shared.NewID()
	newFinding := func() *vulnerability.Finding {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSecret, "betterleaks",
			vulnerability.SeverityHigh, "Stripe key")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	ctisFinding := &ctis.Finding{Secret: &ctis.SecretDetails{Type: "api_key", MaskedValue: reported},
		PartialFingerprints: map[string]string{partialServerSecretHMAC: "rawhash"}}

	unwired := NewFindingProcessor(nil, nil, nil, logger.NewNop())
	f := newFinding()
	unwired.setSecretFields(f, &ctis.Finding{Secret: ctisFinding.Secret})
	if f.SecretFingerprint() != "" {
		t.Fatalf("no key configured, got fingerprint %q", f.SecretFingerprint())
	}

	fpr := vulnerability.NewSecretFingerprinter([]byte("server-secret"))
	wired := NewFindingProcessor(nil, nil, nil, logger.NewNop())
	wired.SetSecretFingerprinter(fpr)
	f = newFinding()
	wired.setSecretFields(f, ctisFinding)
	if f.SecretFingerprint() != "rawhash" {
		t.Fatalf("fingerprint %q, want the server's keyed hash of the raw value", f.SecretFingerprint())
	}
	mac := hmac.New(sha256.New, []byte("openctem/secret-fingerprint/v1/"+tenant.String()))
	mac.Write([]byte(reported))
	if f.SecretFingerprint() == hex.EncodeToString(mac.Sum(nil)[:16]) {
		t.Fatal("fingerprint is derivable from the tenant id alone")
	}
}

// A report cannot set a secret's validity: a fork pull request could claim a
// live secret is dead and switch off the CI gate and its rotation task.
func TestSetSecretFieldsIgnoresReportedValidity(t *testing.T) {
	no := false
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "betterleaks",
		vulnerability.SeverityHigh, "Stripe key")
	if err != nil {
		t.Fatal(err)
	}
	p := NewFindingProcessor(nil, nil, nil, logger.NewNop())
	p.setSecretFields(f, &ctis.Finding{Secret: &ctis.SecretDetails{Type: "api_key", IsValid: &no}})
	if f.SecretValid() != nil {
		t.Fatalf("reported secret.valid stored: %v", *f.SecretValid())
	}
}

// What an uploaded report says about a check (alive, revoked, when) is kept
// as the report's claim and never written where the finding shows a check.
func TestUploadedVerdictIsNeverACheck(t *testing.T) {
	p := NewFindingProcessor(nil, nil, nil, logger.NewNop())
	at := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	for _, claimed := range []bool{true, false} {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "betterleaks",
			vulnerability.SeverityHigh, "Stripe key")
		if err != nil {
			t.Fatal(err)
		}
		p.setSecretFields(f, &ctis.Finding{Secret: &ctis.SecretDetails{Type: "api_key", IsValid: &claimed, IsRevoked: true, VerifiedAt: &at}})
		if f.SecretValid() != nil || f.SecretRevoked() != nil || f.SecretVerifiedAt() != nil {
			t.Fatalf("a report's verdict was stored as a check: valid=%v revoked=%v verified=%v",
				f.SecretValid(), f.SecretRevoked(), f.SecretVerifiedAt())
		}
		md := f.Metadata()
		if md["secret_reported_valid"] != claimed || md["secret_reported_revoked"] != true ||
			md["secret_reported_verified_at"] != "2026-12-30T08:00:00Z" {
			t.Fatalf("what the report said was not kept: %v", md)
		}
	}
}
