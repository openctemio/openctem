package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The record of refused sign-ins on a real database
// (docs/specs/refused-sign-ins-stay-visible.md, scenarios 7, 9 and 11).
// Each test uses days of its own, far from today.
func refusedDays(t *testing.T, from string) (*RefusedSignInRepository, time.Time) {
	t.Helper()
	sqlDB := openSensorDB(t)
	day, err := time.Parse(refusedDayFormat, from)
	if err != nil {
		t.Fatal(err)
	}
	clean := func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM refused_sign_ins WHERE day BETWEEN $1::date AND $1::date + 60`, from)
	}
	clean()
	t.Cleanup(clean)
	return NewRefusedSignInRepository(&DB{DB: sqlDB}), day
}

func refusedGroup(name string, day time.Time, tries int64) refusedsignin.Group {
	return refusedsignin.Group{Key: sha256.Sum256([]byte(name)), Day: day, Reason: refusedsignin.PasswordNoLocalPassword,
		Tries: tries, FirstAt: day.Add(time.Hour), LastAt: day.Add(2 * time.Hour)}
}

func (r *RefusedSignInRepository) dayRows(t *testing.T, day time.Time) (rows, notKept int64) {
	t.Helper()
	if err := r.db.QueryRowContext(context.Background(), `
		SELECT count(*) FILTER (WHERE reason <> 'not_kept'), COALESCE(sum(tries) FILTER (WHERE reason = 'not_kept'), 0)::bigint
		FROM refused_sign_ins WHERE day = $1::date`, day.Format(refusedDayFormat)).Scan(&rows, &notKept); err != nil {
		t.Fatal(err)
	}
	return rows, notKept
}

func TestRefusedSignIns_GroupAndRead_DB(t *testing.T) {
	r, day := refusedDays(t, "2001-01-01")
	ctx := context.Background()
	next := day.AddDate(0, 0, 1)
	late := refusedGroup("a", day, 4)
	late.FirstAt, late.LastAt = day.Add(5*time.Hour), day.Add(6*time.Hour+time.Microsecond)
	reset := refusedGroup("a", next, 1)
	reset.Reason = refusedsignin.ResetNoAccount
	for _, gs := range [][]refusedsignin.Group{{refusedGroup("a", day, 3), refusedGroup("b", day, 1)}, {late, refusedGroup("a", next, 2), reset}} {
		if err := r.Add(ctx, gs, nil, 100); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := r.dayRows(t, day); n != 2 {
		t.Fatalf("%d rows on the first day, want one per address", n)
	}
	got, complete, err := r.ForKey(ctx, sha256.Sum256([]byte("a")), day)
	if err != nil || !complete || len(got) != 2 {
		t.Fatalf("%+v %v %v", got, complete, err)
	}
	for _, f := range got {
		want := int64(9)
		if f.Reason == refusedsignin.ResetNoAccount {
			want = 1
		}
		if f.Tries != want || !f.LastAt.Equal(next.Add(2*time.Hour)) {
			t.Fatalf("%+v, want %d tries", f, want)
		}
	}
	// From the second day on only what happened then.
	if got, _, _ = r.ForKey(ctx, sha256.Sum256([]byte("a")), next); len(got) != 2 || got[0].Tries+got[1].Tries != 3 {
		t.Fatalf("since the second day: %+v", got)
	}
	if got, _, _ = r.ForKey(ctx, sha256.Sum256([]byte("c")), day); len(got) != 0 {
		t.Fatalf("another address: %+v", got)
	}
	// Old days go.
	if n, err := r.Purge(ctx, next); err != nil || n < 2 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if n, _ := r.dayRows(t, day); n != 0 {
		t.Fatal("the old day is still there")
	}
	if n, _ := r.dayRows(t, next); n != 2 {
		t.Fatal("a kept day was purged")
	}
}

func TestRefusedSignIns_DayCap_DB(t *testing.T) {
	r, day := refusedDays(t, "2002-01-01")
	ctx := context.Background()
	next := day.AddDate(0, 0, 1)
	add := func(limit int, notKept map[time.Time]int64, gs ...refusedsignin.Group) {
		t.Helper()
		if err := r.Add(ctx, gs, notKept, limit); err != nil {
			t.Fatal(err)
		}
	}
	add(3, nil, refusedGroup("a", day, 1), refusedGroup("b", day, 1))
	// One place is left: the earliest new one gets it, the known one counts.
	early := refusedGroup("early", day, 1)
	early.FirstAt = day
	add(3, map[time.Time]int64{day: 7}, refusedGroup("a", day, 10), refusedGroup("d", day, 5), early, refusedGroup("e", next, 1))
	if rows, notKept := r.dayRows(t, day); rows != 3 || notKept != 12 {
		t.Fatalf("%d rows, %d tries not kept; want 3 and 12", rows, notKept)
	}
	if rows, notKept := r.dayRows(t, next); rows != 1 || notKept != 0 {
		t.Fatalf("the next day: %d rows, %d not kept", rows, notKept)
	}
	got, complete, err := r.ForKey(ctx, sha256.Sum256([]byte("a")), day)
	if err != nil || complete || len(got) != 1 || got[0].Tries != 11 {
		t.Fatalf("a known address at the cap: %+v, complete %v, %v", got, complete, err)
	}
	if got, _, _ = r.ForKey(ctx, sha256.Sum256([]byte("early")), day); len(got) != 1 {
		t.Fatal("the earliest new address did not get the last place")
	}
	if _, complete, _ = r.ForKey(ctx, sha256.Sum256([]byte("e")), next); !complete {
		t.Fatal("a full day marks the days after it")
	}
}

// Servers that write at the same moment do not pass the cap together.
func TestRefusedSignIns_ParallelWritersKeepTheCap_DB(t *testing.T) {
	r, day := refusedDays(t, "2003-01-01")
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gs := make([]refusedsignin.Group, 20)
			for i := range gs {
				gs[i] = refusedGroup(fmt.Sprintf("w%d-%d", w, i), day, 1)
			}
			if err := r.Add(context.Background(), gs, nil, 50); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if rows, notKept := r.dayRows(t, day); rows != 50 || notKept != 110 {
		t.Fatalf("%d rows, %d not kept; want 50 and 110", rows, notKept)
	}
}

// The table refuses anything that is not a 32-byte key.
func TestRefusedSignIns_NoPlainAddress_DB(t *testing.T) {
	r, day := refusedDays(t, "2004-01-01")
	for _, key := range []string{"person@example.com", ""} {
		if _, err := r.db.ExecContext(context.Background(), `
			INSERT INTO refused_sign_ins VALUES ($1::text::bytea, $2, 'reset_no_account', 1, now(), now())`, key, day); err == nil {
			t.Fatalf("key %q was stored", key)
		}
	}
}

func TestPlatformUserByAddress_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	db := &DB{DB: sqlDB}
	ctx := context.Background()
	id := seedUser(ctx, t, db)
	address := "By-" + id.String()[:8] + "@example.com"
	if _, err := sqlDB.ExecContext(ctx, `UPDATE users SET email = $2, password_hash = 'x', sso_signed_in_at = now() WHERE id = $1`, id.String(), address); err != nil {
		t.Fatal(err)
	}
	d := NewPlatformUserDirectory(db)
	u, err := d.ByAddress(ctx, "by-"+id.String()[:8]+"@EXAMPLE.com")
	if err != nil || u.ID != id.String() || !u.HasPassword || !u.UsesOrganization {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err := d.ByAddress(ctx, "%"+address[1:]); !shared.IsNotFound(err) {
		t.Fatalf("part of an address: %v", err)
	}
}

// The size at the cap (docs/specs, "Data"). Runs only on request.
func TestRefusedSignIns_SizeAtTheCap_DB(t *testing.T) {
	if os.Getenv("REFUSED_SIGN_INS_SIZE") == "" {
		t.Skip("set REFUSED_SIGN_INS_SIZE=1 to measure")
	}
	r, day := refusedDays(t, "2005-01-01")
	ctx := context.Background()
	for d := range refusedsignin.KeptDays {
		for batch := range 5 {
			gs := make([]refusedsignin.Group, 1000)
			for i := range gs {
				gs[i] = refusedGroup(fmt.Sprintf("%d-%d-%d", d, batch, i), day.AddDate(0, 0, d), 1)
			}
			if err := r.Add(ctx, gs, nil, refusedsignin.NewRowsPerDay); err != nil {
				t.Fatal(err)
			}
		}
	}
	var size string
	var rows int
	if err := r.db.QueryRowContext(ctx, `SELECT pg_size_pretty(pg_total_relation_size('refused_sign_ins')), count(*) FROM refused_sign_ins`).Scan(&size, &rows); err != nil {
		t.Fatal(err)
	}
	last := day.AddDate(0, 0, refusedsignin.KeptDays-1)
	full := make([]refusedsignin.Group, 1000)
	for i := range full {
		full[i] = refusedGroup(fmt.Sprintf("over-%d", i), last, 1)
	}
	start := time.Now()
	if err := r.Add(ctx, full, nil, refusedsignin.NewRowsPerDay); err != nil {
		t.Fatal(err)
	}
	write := time.Since(start)
	start = time.Now()
	if _, _, err := r.ForKey(ctx, sha256.Sum256([]byte("3-1-7")), day); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d rows: %s; a write of 1000 at the cap %v; one lookup %v", rows, size, write, time.Since(start))
}
