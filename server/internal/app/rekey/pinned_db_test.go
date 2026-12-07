package rekey

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
)

// seedTenantID is the organization seedAll creates (with a custom template).
const seedTenantID = "11111111-1111-7111-8111-111111111111"

// addSensor inserts a live sensor of the seeded organization: "key_bound"
// is a paired sensor (it pinned the content keys), "bearer" one that joined
// with a sensor key.
func addSensor(t *testing.T, db *sql.DB, authKind, status string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO sensors
		(id, tenant_id, name, type, description, capabilities, execution_mode, status, health,
		 api_key_hash, api_key_prefix, auth_kind, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'sensor-' || substr(md5(random()::text), 1, 8), 'sensor', '', '{}', 'daemon', $2, 'unknown',
		        md5(random()::text), '', $3, now(), now())`, seedTenantID, status, authKind); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
}

// derivedHex is the signing key value the encryption key derives today:
// what `rekey -write-signing-keys` writes.
func derivedHex(t *testing.T, encKey string, derive func([]byte) ([]byte, error)) string {
	t.Helper()
	raw, err := crypto.ParseKey(encKey, "")
	if err != nil {
		t.Fatal(err)
	}
	m, err := derive(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(m)
}

func pinnedKey(t *testing.T, p *PinnedReport, name string) PinnedKey {
	t.Helper()
	if p == nil {
		t.Fatal("no pinned-key report")
	}
	for _, k := range p.Keys {
		if k.Name == name {
			return k
		}
	}
	t.Fatalf("no %q in the pinned-key report", name)
	return PinnedKey{}
}

// A paired sensor and no APP_CONTENT_SIGNING_KEY: the apply is refused
// before anything is written, and the dry run reports the same without
// failing.
func TestRekey_RefusesWhilePairedSensorsHoldDerivedContentKeys(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	want := seedAll(t, db, oldKey)
	addSensor(t, db, "key_bound", "active")
	keys := Keys{Old: oldKey, New: newKey}
	// The template key is kept, so only the content key blocks.
	sk := SigningKeys{Template: derivedHex(t, oldKey, scannertemplate.MasterFromEncryptionKey)}

	rep, err := Run(ctx, db, keys, Options{Sweep: true, SigningKeys: sk})
	if err != nil {
		t.Fatalf("dry run must report, not refuse: %v", err)
	}
	if c := pinnedKey(t, rep.Pinned, PinnedContent); !c.Blocks || !c.Changes || c.Sensors != 1 {
		t.Errorf("dry run content key = %+v, want blocking for 1 sensor", c)
	}

	rep, err = Run(ctx, db, keys, Options{Apply: true, Sweep: true, SigningKeys: sk})
	if !errors.Is(err, ErrSensorKeysChange) {
		t.Fatalf("apply err = %v, want ErrSensorKeysChange", err)
	}
	if rep == nil || rep.Committed || len(rep.Counts) != 0 {
		t.Fatalf("refused apply must do nothing: %+v", rep)
	}
	blocking := rep.Pinned.Blocking()
	if len(blocking) != 1 || blocking[0].Variable != "APP_CONTENT_SIGNING_KEY" {
		t.Errorf("blocking = %+v, want only APP_CONTENT_SIGNING_KEY", blocking)
	}
	if p := pinnedKey(t, rep.Pinned, PinnedPairing); !p.Changes || p.Blocks || p.Sensors != 1 {
		t.Errorf("pairing key = %+v, want reported as changing, never blocking", p)
	}
	assertAll(t, readAll(t, db, oldKey), want, "after refused apply (still OLD)")
}

// A live sensor of an organization with custom templates may hold the
// template keys: an unset APP_TEMPLATE_SIGNING_KEY refuses too, whatever
// way the sensor joined.
func TestRekey_RefusesWhileSensorsMayHoldDerivedTemplateKeys(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	seedAll(t, db, oldKey)
	addSensor(t, db, "bearer", "active")

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true})
	if !errors.Is(err, ErrSensorKeysChange) {
		t.Fatalf("apply err = %v, want ErrSensorKeysChange", err)
	}
	blocking := rep.Pinned.Blocking()
	if len(blocking) != 1 || blocking[0].Variable != "APP_TEMPLATE_SIGNING_KEY" {
		t.Errorf("blocking = %+v, want only APP_TEMPLATE_SIGNING_KEY (a bearer sensor pinned no content keys)", blocking)
	}
}

// No live sensor (none, or only revoked ones): nothing holds the keys, and
// the apply goes ahead without any variable set.
func TestRekey_AppliesWithNoLiveSensors(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	want := seedAll(t, db, oldKey)
	addSensor(t, db, "key_bound", "revoked")

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true})
	if err != nil || !rep.Committed {
		t.Fatalf("apply: committed=%v err=%v", rep != nil && rep.Committed, err)
	}
	if b := rep.Pinned.Blocking(); len(b) != 0 {
		t.Errorf("blocking = %+v, want none", b)
	}
	assertAll(t, readAll(t, db, newKey), want, "after apply (NEW)")
}

// The override lets the apply go ahead and still reports what changes.
func TestRekey_AppliesWithAcceptSensorRePair(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	want := seedAll(t, db, oldKey)
	addSensor(t, db, "key_bound", "active")

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true, AcceptSensorRePair: true})
	if err != nil || !rep.Committed {
		t.Fatalf("apply: committed=%v err=%v", rep != nil && rep.Committed, err)
	}
	if b := rep.Pinned.Blocking(); len(b) != 2 {
		t.Errorf("blocking = %+v, want content and template keys reported", b)
	}
	assertAll(t, readAll(t, db, newKey), want, "after apply (NEW)")
}

// With both variables set to the keys the old encryption key derives (what
// -write-signing-keys writes), the sensors keep their keys and the apply
// goes ahead. A value that is set but not the derived one is flagged.
func TestRekey_AppliesWhenSigningKeysAreKept(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	seedAll(t, db, oldKey)
	addSensor(t, db, "key_bound", "active")
	sk := SigningKeys{
		Content:  derivedHex(t, oldKey, contentpack.MasterFromEncryptionKey),
		Template: randomHexKey(t), // set long ago, independent of the encryption key
	}

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true, SigningKeys: sk})
	if err != nil || !rep.Committed {
		t.Fatalf("apply: committed=%v err=%v", rep != nil && rep.Committed, err)
	}
	if c := pinnedKey(t, rep.Pinned, PinnedContent); c.Changes || c.Blocks || c.NotDerived {
		t.Errorf("content key = %+v, want kept", c)
	}
	if tk := pinnedKey(t, rep.Pinned, PinnedTemplate); tk.Changes || tk.Blocks || !tk.NotDerived {
		t.Errorf("template key = %+v, want kept and flagged as not the derived key", tk)
	}
}

// An invalid variable is what the server rejects: the key is not kept.
func TestRekey_InvalidSigningKeyCountsAsUnset(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	seedAll(t, db, oldKey)
	addSensor(t, db, "key_bound", "active")
	sk := SigningKeys{Content: "not-a-key", Template: derivedHex(t, oldKey, scannertemplate.MasterFromEncryptionKey)}

	_, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true, SigningKeys: sk})
	if !errors.Is(err, ErrSensorKeysChange) {
		t.Fatalf("apply err = %v, want ErrSensorKeysChange", err)
	}
}
