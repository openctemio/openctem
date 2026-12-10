package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"time"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/keyinventory"
	"github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// keyInventoryFacts turns the configuration into the inventory's facts:
// whether each secret is set and where from. Only booleans and file paths
// leave this function; no secret value does.
func keyInventoryFacts(cfg *config.Config) keyinventory.Config {
	enc := cfg.Encryption.IsConfigured()
	tv3 := cfg.SensorConfig.TransportV3
	caFile := tv3.CACertFile
	if caFile == "" && tv3.CADir != "" {
		caFile = filepath.Join(tv3.CADir, "sensor-ca.pem")
	}
	return keyinventory.Config{
		Secrets: keyinventory.SecretFacts{
			EncryptionKey:                enc,
			FingerprintKey:               cfg.Encryption.FingerprintKey != "",
			FingerprintFromEncryptionKey: cfg.IsDevelopment(),
			SessionKeySet:                cfg.Auth.JWTSecret != "",
			SessionKeyDerived:            cfg.Auth.JWTSecretDerived,
			OAuthStateSet:                cfg.OAuth.StateSecret != "",
			OAuthStateDerived:            cfg.OAuth.StateSecretDerived,
			SensorPepperFromEnvironment:  cfg.SensorConfig.KeyPepper != "",
			TemplateKeyFromEnvironment:   cfg.Encryption.TemplateSigningKey != "",
			ContentKeyFromEnvironment:    cfg.Encryption.ContentSigningKey != "",
		},
		SensorCAFile:            caFile,
		SensorCAFromEnvironment: tv3.CACertFile != "",
		JobsSigned:              cfg.SensorConfig.SignerSocket != "",
	}
}

// maxSAMLInventoryPages bounds the SAML certificate scan of one inventory
// read (500 organizations a page).
const maxSAMLInventoryPages = 40

// newKeyInventory wires the console's key inventory to the live sources.
func newKeyInventory(cfg *config.Config, svc *Services, repos *Repositories, db *postgres.DB,
	platformCA *sensor.PlatformCASource) *keyinventory.Service {
	kc := keyInventoryFacts(cfg)
	kc.Secrets.TemplateKeyConfigured = svc.TemplateKeys != nil
	kc.Secrets.ContentKeyConfigured = svc.ContentSigner != nil
	kc.Secrets.PairingConfigured = svc.SensorPairing != nil

	d := keyinventory.Deps{}
	if db != nil {
		d.Sensors = func(ctx context.Context) (int64, int64, error) {
			ops, err := postgres.ReadOpsSnapshot(ctx, db.DB)
			if err != nil {
				return 0, 0, err
			}
			var total, online int64
			for _, s := range ops.Sensors {
				total += s.Count
				if s.Health == "online" {
					online += s.Count
				}
			}
			return total, online, nil
		}
	}
	if js := svc.JobSigner; js != nil {
		d.SignerKeys = js.Keys
		d.SignerKeySet = js.KeySet
	}
	if sp := svc.SensorPairing; sp != nil {
		d.PairingKey = sp.PlatformPublicKey
	}
	if cs := svc.ContentSigner; cs != nil {
		d.ContentKey = cs.PlatformPublicKey
	}
	if platformCA != nil {
		d.PlatformCA = func() ([]keyinventory.CertInfo, bool, error) {
			if !platformCA.Configured() {
				return nil, false, nil
			}
			ca, err := platformCA.Get()
			if err != nil || ca == nil {
				return nil, true, err
			}
			return platformCACerts([]byte(ca.PEM)), true, nil
		}
	}
	if repos != nil && repos.SAMLProvider != nil {
		samlRepo := repos.SAMLProvider
		d.SAML = func(ctx context.Context) (keyinventory.SAMLSummary, error) {
			return summarizeSAMLCertificates(ctx, time.Now(), func(ctx context.Context, after shared.ID) ([]string, shared.ID, error) {
				recs, err := samlRepo.ListEnabledCertificates(ctx, after, 500)
				if err != nil || len(recs) == 0 {
					return nil, shared.ID{}, err
				}
				pems := make([]string, 0, len(recs))
				for _, r := range recs {
					pems = append(pems, r.Certificate)
				}
				return pems, recs[len(recs)-1].TenantID, nil
			})
		}
	}
	return keyinventory.New(kc, d)
}

// platformCACerts reads the public facts of every certificate in the
// platform CA bundle (the source keeps CERTIFICATE blocks only).
func platformCACerts(bundle []byte) []keyinventory.CertInfo {
	var out []keyinventory.CertInfo
	for {
		var blk *pem.Block
		blk, bundle = pem.Decode(bundle)
		if blk == nil {
			return out
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, keyinventory.CertFacts(c))
		}
	}
}

// summarizeSAMLCertificates pages through the enabled SAML configurations
// and counts their certificates by expiry. Only expiry dates leave it.
func summarizeSAMLCertificates(ctx context.Context, now time.Time,
	page func(ctx context.Context, after shared.ID) ([]string, shared.ID, error)) (keyinventory.SAMLSummary, error) {
	var (
		sum                   keyinventory.SAMLSummary
		after                 shared.ID
		nearestValid, lastOld time.Time
	)
	for i := 0; i < maxSAMLInventoryPages; i++ {
		pems, next, err := page(ctx, after)
		if err != nil {
			return keyinventory.SAMLSummary{}, err
		}
		if len(pems) == 0 {
			break
		}
		for _, p := range pems {
			na := auth.CertificateNotAfter(p)
			if na.IsZero() {
				continue
			}
			sum.Certificates++
			switch left := na.Sub(now); {
			case left <= 0:
				sum.Expired++
				if na.After(lastOld) {
					lastOld = na
				}
			default:
				if left <= keyinventory.CertificateWarnWithin {
					sum.ExpiringSoon++
				}
				if nearestValid.IsZero() || na.Before(nearestValid) {
					nearestValid = na
				}
			}
		}
		after = next
	}
	sum.Nearest = nearestValid
	if sum.Nearest.IsZero() {
		sum.Nearest = lastOld
	}
	return sum, nil
}
