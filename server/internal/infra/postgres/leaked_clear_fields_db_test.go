package postgres

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func clearFieldsStore(t *testing.T, db *DB, letter string) *LeakedClearFields {
	t.Helper()
	key := []byte(strings.Repeat(letter, 32))
	enc, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return NewLeakedClearFields(db.DB, credential.NewSecretProtector(enc, key))
}

func detailsText(t *testing.T, db *DB, id string) string {
	t.Helper()
	var v string
	if err := db.QueryRowContext(context.Background(), `SELECT details::text || updated_at::text || state FROM exposure_events WHERE id = $1`, id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The count is the rows and organizations that hold a readable field, and
// counting changes nothing. Encrypting takes them all, touches no other row,
// and a second run finds none.
func TestLeakedClearFields_CountAndEncrypt_DB(t *testing.T) {
	db := &DB{DB: openStatsTestDB(t)}
	ctx := context.Background()
	a, b := seedTestTenant(ctx, t, db.DB), seedTestTenant(ctx, t, db.DB)
	s := clearFieldsStore(t, db, "k")
	base, err := s.Count(ctx)
	if err != nil {
		t.Fatal(err)
	}

	old := seedLeak(t, db, a, "old", "stealer_log", map[string]any{"extra_pass": "planted-a", "extra_country": "VN"})
	card := seedLeak(t, db, b, "old", "stealer_log", map[string]any{"extra_country": map[string]any{"pw": "planted-b"}, "n": 9007199254740993})
	long := seedLeak(t, db, b, "old", "stealer_log", map[string]any{"extra_country": strings.Repeat("é", 101)})
	fine := seedLeak(t, db, a, "fine", "stealer_log", map[string]any{"extra_country": "VN", "extra_score": 7, "extra_os": strings.Repeat("a", 200), "extra_x": credential.RedactedValue})
	otherKind := shared.NewID().String()
	if _, err := db.ExecContext(ctx, `INSERT INTO exposure_events (id, tenant_id, event_type, severity, state, title, fingerprint, source, details)
		VALUES ($1, $2, 'port_open', 'low', 'active', 'port', $3, 'scan', '{"extra_pass": "kept"}')`, otherKind, a.String(), otherKind); err != nil {
		t.Fatal(err)
	}

	before := map[string]string{}
	for _, id := range []string{old, card, long, fine, otherKind} {
		before[id] = detailsText(t, db, id)
	}
	n, err := s.Count(ctx)
	if err != nil || n.Accounts-base.Accounts != 3 || n.Organizations-base.Organizations != 2 {
		t.Fatalf("count %+v (before %+v), %v", n, base, err)
	}
	for id, want := range before {
		if detailsText(t, db, id) != want {
			t.Fatal("counting changed a row")
		}
	}

	var start time.Time
	if err := db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&start); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Encrypt(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{old, card, long} {
		if got := detailsText(t, db, id); strings.Contains(got, "planted") || strings.Contains(got, "éé") {
			t.Errorf("still readable: %s", got)
		}
	}
	if !strings.Contains(detailsText(t, db, old), `"extra_country": "VN"`) || !strings.Contains(detailsText(t, db, card), "9007199254740993") {
		t.Error("a harmless field was lost")
	}
	if detailsText(t, db, fine) != before[fine] || detailsText(t, db, otherKind) != before[otherKind] {
		t.Error("a row without a readable secret was changed")
	}
	var state string
	var lastSeen, history int
	if err := db.QueryRowContext(ctx, `SELECT state, (last_seen_at < $2)::int, (SELECT count(*) FROM exposure_state_history WHERE exposure_event_id = e.id)
		FROM exposure_events e WHERE id = $1`, old, start).Scan(&state, &lastSeen, &history); err != nil || state != "active" || lastSeen != 1 || history != 0 {
		t.Errorf("the state (%s), last seen or history (%d) of the leak changed (%v)", state, history, err)
	}
	if done, _, err := s.Encrypt(ctx, time.Minute); err != nil || done != 0 {
		t.Errorf("second run: %d rows, %v", done, err)
	}
	if n, err := s.Count(ctx); err != nil || n.Accounts != 0 {
		t.Errorf("left %+v, %v", n, err)
	}
}

// Two administrators press at once, over more than one batch: every row is
// encrypted exactly once. A run without time left stops between batches.
func TestLeakedClearFields_TwoRunsAtOnce_DB(t *testing.T) {
	db := &DB{DB: openStatsTestDB(t)}
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db.DB)
	s := clearFieldsStore(t, db, "k")
	if _, _, err := s.Encrypt(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	const rows = 2*leakedClearFieldsBatch + 7
	for i := range rows {
		seedLeak(t, db, tenant, "old", "stealer_log", map[string]any{"extra_pass": fmt.Sprintf("planted-%d", i)})
	}
	if done, _, err := s.Encrypt(ctx, 0); err != nil || done != leakedClearFieldsBatch {
		t.Fatalf("a run without time: %d rows, %v", done, err)
	}
	var wg sync.WaitGroup
	done := make([]int, 2)
	for i := range done {
		wg.Go(func() {
			n, _, err := s.Encrypt(ctx, time.Minute)
			if err != nil {
				t.Error(err)
			}
			done[i] = n
		})
	}
	wg.Wait()
	if done[0]+done[1] != rows-leakedClearFieldsBatch {
		t.Errorf("%v rows, want %d together", done, rows-leakedClearFieldsBatch)
	}
}

// Sealed fields of another key cannot be merged: such a row is counted as
// skipped, stays as it is, and does not keep the run going.
func TestLeakedClearFields_SkipsWhatItCannotOpen_DB(t *testing.T) {
	db := &DB{DB: openStatsTestDB(t)}
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db.DB)
	s := clearFieldsStore(t, db, "k")
	if _, _, err := s.Encrypt(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	id := seedLeak(t, db, tenant, "old", "stealer_log", map[string]any{"extra_pass": "planted",
		credential.DetailExtraCiphertext: "bm90IG91cnM=", credential.DetailExtraScheme: credential.SecretSchemeAESGCM, credential.DetailExtraNames: []string{"pin"}})
	before := detailsText(t, db, id)
	if done, skipped, err := s.Encrypt(ctx, time.Minute); err != nil || done != 0 || skipped != 1 {
		t.Errorf("done %d, skipped %d, %v", done, skipped, err)
	}
	if detailsText(t, db, id) != before {
		t.Error("the row changed")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM exposure_events WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
}
