package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/feedrelay"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Rounds created while the server clock ran three hours ahead move back
// together: the newest is created now, order and durations stay. Rounds with
// real times are not touched, and a time written after the clock was set back
// is kept. Two replicas that correct at the same moment move nothing twice.
func TestFeedRelayRounds_CorrectFuture_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewFeedRelayRoundRepository(&DB{DB: db})
	now := time.Now().UTC().Truncate(time.Millisecond)
	add := func(status string, created, claimed, delivered time.Duration) shared.ID {
		t.Helper()
		at := func(d time.Duration) *time.Time {
			if d == 0 {
				return nil
			}
			v := now.Add(d)
			return &v
		}
		rd := &feedrelay.Round{ID: shared.NewID(), Feed: feedrelay.FeedVersionCheck, Phase: feedrelay.PhaseHead, Status: status,
			ClaimedAt: at(claimed), CreatedAt: now.Add(created), ExpiresAt: now.Add(created + 30*time.Minute), DeliveredAt: at(delivered)}
		if err := repo.Create(ctx, rd); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM feed_relay_rounds WHERE id = $1`, rd.ID.String())
		})
		return rd.ID
	}
	const ahead = 3 * time.Hour
	old := add(feedrelay.StatusDone, -time.Hour, -50*time.Minute, -40*time.Minute)
	skew := add(feedrelay.StatusDone, 2*time.Minute, 0, 0)
	first := add(feedrelay.StatusDone, ahead-40*time.Minute, ahead-39*time.Minute, ahead-38*time.Minute)
	newest := add(feedrelay.StatusOpen, ahead, -time.Second, 0)

	// Both replicas wait for the same rows, then go on together.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT id FROM feed_relay_rounds WHERE feed = $1 FOR UPDATE`, feedrelay.FeedVersionCheck); err != nil {
		t.Fatal(err)
	}
	type result struct {
		moved []feedrelay.ClockCorrection
		err   error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			moved, err := repo.CorrectFuture(ctx, now)
			results <- result{moved, err}
		}()
	}
	time.Sleep(500 * time.Millisecond)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var moved []feedrelay.ClockCorrection
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		moved = append(moved, r.moved...)
	}
	if len(moved) != 1 || moved[0].Feed != feedrelay.FeedVersionCheck || moved[0].Rounds != 2 || moved[0].Back.Round(time.Second) != ahead {
		t.Errorf("corrections %+v, want one of 2 rounds by %s", moved, ahead)
	}

	check := func(name string, id shared.ID, created time.Duration, claimed, delivered *time.Duration) {
		t.Helper()
		rd, err := scanFeedRelayRound(db.QueryRowContext(ctx, `SELECT `+feedRelayRoundColumns+` FROM feed_relay_rounds WHERE id = $1`, id.String()))
		if err != nil {
			t.Fatal(err)
		}
		if got := rd.CreatedAt.Sub(now); got != created {
			t.Errorf("%s: created %s from now, want %s", name, got, created)
		}
		if got := rd.ExpiresAt.Sub(rd.CreatedAt); got != 30*time.Minute {
			t.Errorf("%s: lives %s, want 30m", name, got)
		}
		for what, v := range map[string]struct {
			got  *time.Time
			want *time.Duration
		}{"claimed": {rd.ClaimedAt, claimed}, "delivered": {rd.DeliveredAt, delivered}} {
			if (v.got == nil) != (v.want == nil) || (v.got != nil && v.got.Sub(now) != *v.want) {
				t.Errorf("%s: %s at %v, want %v from %v", name, what, v.got, v.want, now)
			}
		}
	}
	d := func(v time.Duration) *time.Duration { return &v }
	check("real round", old, -time.Hour, d(-50*time.Minute), d(-40*time.Minute))
	check("replica skew", skew, 2*time.Minute, nil, nil)
	check("older round", first, -40*time.Minute, d(-39*time.Minute), d(-38*time.Minute))
	check("newest round", newest, 0, d(-time.Second), nil)

	if again, err := repo.CorrectFuture(ctx, now); err != nil || len(again) != 0 {
		t.Errorf("corrected again: %+v, %v", again, err)
	}
}
