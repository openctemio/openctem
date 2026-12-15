package rekey

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
)

// Keys that sensors hold. Three keys the server uses towards sensors are
// derived from APP_ENCRYPTION_KEY unless their own variable is set, and a
// sensor keeps the public half outside the platform:
//
//   - content signing keys (APP_CONTENT_SIGNING_KEY): every paired sensor
//     receives them at pairing and accepts a content pack only when one of
//     them signed it. A new key means new content packs are refused until the
//     sensor is paired again.
//   - template signing keys (APP_TEMPLATE_SIGNING_KEY): an operator copies an
//     organization's key into SENSOR_TEMPLATE_SIGNING_KEYS on a sensor that
//     does not verify signed jobs. A new key means custom templates are
//     refused until the setting is updated.
//   - the sensor pairing key (no variable yet): a sensor checks it while
//     pairing, and one started with SENSOR_PLATFORM_KEY only pairs with that
//     key. A new key means pairing requests open now must start again and
//     that setting must be updated before the next pairing. Paired sensors
//     keep working.
//
// Run refuses to apply a rotation that would change a key sensors already
// hold and that its variable could have kept (the first two), unless the
// caller accepts re-pairing (Options.AcceptSensorRePair). The pairing key
// cannot be kept yet, so it is reported, never refused.

// SigningKeys are the values of APP_CONTENT_SIGNING_KEY and
// APP_TEMPLATE_SIGNING_KEY the server runs with. "" means unset: the key is
// derived from the encryption key.
type SigningKeys struct {
	Content, Template string
}

// Pinned key names, as Report.Pinned lists them.
const (
	PinnedContent  = "content signing keys"
	PinnedTemplate = "template signing keys"
	PinnedPairing  = "sensor pairing key"
)

// PinnedKey is one key sensors hold that the encryption key may decide.
type PinnedKey struct {
	Name string
	// Variable keeps the key independent of the encryption key; "" when
	// there is none.
	Variable string
	// Sensors counts the sensors that may hold the key.
	Sensors int
	// Changes is true when the rotation gives the key a new value: its
	// variable is unset (or not a valid key), or it has none.
	Changes bool
	// NotDerived is true when the variable is set but differs from the key
	// the old encryption key derives: sensors paired while it was unset hold
	// the derived key and already refuse what the set one signs.
	NotDerived bool
	// Blocks is true when the change would break sensors and the variable
	// could prevent it.
	Blocks bool
}

// PinnedReport says which keys sensors hold change with this rotation.
type PinnedReport struct {
	Keys []PinnedKey
	// OpenPairings counts pairing requests still in progress; they must
	// start again once the pairing key changes.
	OpenPairings int
}

// Blocking returns the keys that stop an apply.
func (p *PinnedReport) Blocking() []PinnedKey {
	if p == nil {
		return nil
	}
	var out []PinnedKey
	for _, k := range p.Keys {
		if k.Blocks {
			out = append(out, k)
		}
	}
	return out
}

// ErrSensorKeysChange is returned by an apply that would change keys paired
// sensors hold; nothing is written.
var ErrSensorKeysChange = errors.New("rekey: refused: paired sensors hold signing keys derived from the old encryption key (nothing written)")

// checkPinned counts the sensors that hold each key, inside the run's
// transaction so the count and the re-encryption see the same rows.
func checkPinned(ctx context.Context, tx *sql.Tx, k Keys, sk SigningKeys) (*PinnedReport, error) {
	oldRaw, err := crypto.ParseKey(k.Old, k.OldFormat)
	if err != nil {
		return nil, fmt.Errorf("old key: %w", err)
	}
	var paired, templated, open int
	// A paired sensor (key-bound identity) received the content keys at
	// pairing. Revoked sensors no longer run anything.
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensors
		WHERE auth_kind = 'key_bound' AND status <> 'revoked'`).Scan(&paired); err != nil {
		return nil, fmt.Errorf("count paired sensors: %w", err)
	}
	// Any live sensor of an organization with custom templates may have its
	// template key configured, whatever way it joined.
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensors s
		WHERE s.status <> 'revoked'
		  AND EXISTS (SELECT 1 FROM scanner_templates t WHERE t.tenant_id = s.tenant_id)`).Scan(&templated); err != nil {
		return nil, fmt.Errorf("count sensors with custom templates: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensor_pairings
		WHERE status IN ('expecting', 'pending', 'approved') AND expires_at > now()`).Scan(&open); err != nil {
		return nil, fmt.Errorf("count open pairings: %w", err)
	}

	rep := &PinnedReport{OpenPairings: open}
	rep.Keys = append(rep.Keys,
		signingKey(PinnedContent, "APP_CONTENT_SIGNING_KEY", sk.Content, paired, oldRaw, contentpack.MasterFromEncryptionKey),
		signingKey(PinnedTemplate, "APP_TEMPLATE_SIGNING_KEY", sk.Template, templated, oldRaw, scannertemplate.MasterFromEncryptionKey),
		PinnedKey{Name: PinnedPairing, Sensors: paired, Changes: true},
	)
	return rep, nil
}

func signingKey(name, variable, value string, sensors int, oldRaw []byte, derive func([]byte) ([]byte, error)) PinnedKey {
	pk := PinnedKey{Name: name, Variable: variable, Sensors: sensors}
	set, err := crypto.ParseKey(value, "")
	if value == "" || err != nil || len(set) != 32 {
		// Unset, or a value the server rejects: the server derives the
		// key from the encryption key (or signs nothing), so it follows it.
		pk.Changes = true
		pk.Blocks = sensors > 0
		return pk
	}
	if derived, err := derive(oldRaw); err == nil && subtle.ConstantTimeCompare(derived, set) != 1 {
		pk.NotDerived = true
	}
	return pk
}
