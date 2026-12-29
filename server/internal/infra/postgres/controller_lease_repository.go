package postgres

// Controller leases (RFC-046 §11, B1, P1.8).
// See docs/rfcs/RFC-046-scans-redesign.md.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/controllerlease"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ControllerLeaseRepository stores controller leases.
type ControllerLeaseRepository struct {
	db *DB
}

// NewControllerLeaseRepository creates a ControllerLeaseRepository.
func NewControllerLeaseRepository(db *DB) *ControllerLeaseRepository {
	return &ControllerLeaseRepository{db: db}
}

var _ controllerlease.Store = (*ControllerLeaseRepository)(nil)

// impossibleLeaseSQL is true for a row of controller_leases that no holder can
// have written with the right time: it was taken in the future, or it ends
// later than the longest lease (controllerlease.MaxTTL) taken now. Such a row
// was stored while the server clock ran ahead, and would block its job until
// the clock reaches it. Both limits leave shared.ClockTolerance, so a valid
// lease never matches.
var impossibleLeaseSQL = fmt.Sprintf(`(controller_leases.acquired_at > NOW() + interval '%d seconds'
	OR controller_leases.expires_at > NOW() + interval '%d seconds')`,
	int64(shared.ClockTolerance.Seconds()), int64((controllerlease.MaxTTL + shared.ClockTolerance).Seconds()))

// leftoverLeaseSQL is true for the lease of a background controller that ends
// later than such a lease can (controllerlease.ControllerTTL, plus
// shared.ClockTolerance). Versions up to v0.37.0 took these leases for a whole
// interval, up to 24 hours, and a server killed during a run left them behind.
// Other leases may be taken for longer on purpose and never match.
var leftoverLeaseSQL = fmt.Sprintf(`(starts_with(controller_leases.name, '%s')
	AND controller_leases.expires_at > NOW() + interval '%d seconds')`,
	controllerlease.ControllerPrefix, int64((controllerlease.ControllerTTL + shared.ClockTolerance).Seconds()))

// TryAcquire takes name when nobody holds it, the holder's lease expired, the
// lease is impossible (impossibleLeaseSQL) or was left by an earlier version
// (leftoverLeaseSQL), in one statement: an insert, or an update guarded on the
// times. Two replicas racing for it: exactly one gets
// a row back. A holder that lost its lease this way is fenced off by the epoch.
func (r *ControllerLeaseRepository) TryAcquire(ctx context.Context, name, holder string, ttl time.Duration) (controllerlease.Lease, bool, error) {
	ttl = controllerlease.ClampTTL(ttl)
	var epoch int64
	var ahead sql.NullFloat64 // seconds the replaced lease lay in the future, when impossible or left over
	var clock sql.NullBool    // it was impossible, not left over
	err := r.db.QueryRowContext(ctx, `
		WITH ahead AS (
			SELECT EXTRACT(EPOCH FROM GREATEST(acquired_at, expires_at) - NOW())::float8 AS secs,
				`+impossibleLeaseSQL+` AS clock
			FROM controller_leases WHERE name = $1 AND (`+impossibleLeaseSQL+` OR `+leftoverLeaseSQL+`)
		)
		INSERT INTO controller_leases (name, holder, epoch, expires_at, acquired_at)
		VALUES ($1, $2, 1, NOW() + make_interval(secs => $3), NOW())
		ON CONFLICT (name) DO UPDATE
		SET holder = EXCLUDED.holder,
		    epoch = controller_leases.epoch + 1,
		    expires_at = EXCLUDED.expires_at,
		    acquired_at = NOW()
		WHERE controller_leases.expires_at < NOW() OR `+impossibleLeaseSQL+` OR `+leftoverLeaseSQL+`
		RETURNING epoch, (SELECT secs FROM ahead), (SELECT clock FROM ahead)`,
		name, holder, ttl.Seconds()).Scan(&epoch, &ahead, &clock)
	if errors.Is(err, sql.ErrNoRows) {
		return controllerlease.Lease{}, false, nil
	}
	if err != nil {
		return controllerlease.Lease{}, false, fmt.Errorf("failed to acquire lease %q: %w", name, err)
	}
	if ahead.Valid {
		left := time.Duration(ahead.Float64 * float64(time.Second)).Round(time.Second).String()
		if clock.Bool {
			slog.WarnContext(ctx, "background job lease lay in the future and was taken over: the server clock ran ahead and was set back",
				"lease", name, "ahead", left)
		} else {
			slog.InfoContext(ctx, "background job lease left by an earlier version was taken over", "lease", name, "left", left)
		}
	}
	return controllerlease.Lease{Name: name, Holder: holder, Epoch: epoch}, true, nil
}

// Renew extends l by ttl, only while l still holds it and has not expired. A
// lease taken while the clock ran ahead gets a possible start again, so its
// holder keeps it.
func (r *ControllerLeaseRepository) Renew(ctx context.Context, l controllerlease.Lease, ttl time.Duration) (bool, error) {
	ttl = controllerlease.ClampTTL(ttl)
	res, err := r.db.ExecContext(ctx, `
		UPDATE controller_leases
		SET expires_at = NOW() + make_interval(secs => $4), acquired_at = LEAST(acquired_at, NOW())
		WHERE name = $1 AND holder = $2 AND epoch = $3 AND expires_at > NOW()`,
		l.Name, l.Holder, l.Epoch, ttl.Seconds())
	if err != nil {
		return false, fmt.Errorf("failed to renew lease %q: %w", l.Name, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read rows affected: %w", err)
	}
	return n > 0, nil
}

// Release expires l at once if it still holds it; the epoch is kept so the
// next holder's take bumps it. It stores a fixed time in the past, not NOW():
// a release while the clock runs ahead would block the job until the clock
// reaches that time.
func (r *ControllerLeaseRepository) Release(ctx context.Context, l controllerlease.Lease) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE controller_leases SET expires_at = 'epoch'::timestamptz
		WHERE name = $1 AND holder = $2 AND epoch = $3`,
		l.Name, l.Holder, l.Epoch); err != nil {
		return fmt.Errorf("failed to release lease %q: %w", l.Name, err)
	}
	return nil
}

// Holder returns who took name last, "" when nobody did.
func (r *ControllerLeaseRepository) Holder(ctx context.Context, name string) (string, error) {
	var holder string
	err := r.db.QueryRowContext(ctx, `SELECT holder FROM controller_leases WHERE name = $1`, name).Scan(&holder)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("failed to read the holder of lease %q: %w", name, err)
	}
	return holder, nil
}

var (
	holderOnce sync.Once
	holderID   string
)

// LeaseHolderID identifies this API process as a lease holder: host, pid and
// a random suffix, so two processes never share an identity.
func LeaseHolderID() string {
	holderOnce.Do(func() {
		host, _ := os.Hostname()
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		holderID = fmt.Sprintf("%s:%d:%s", host, os.Getpid(), hex.EncodeToString(b))
		if len(holderID) > 200 {
			holderID = holderID[len(holderID)-200:]
		}
	})
	return holderID
}

// tryLeaseLock takes the lease name for this process and keeps renewing it
// every ttl/3 until the returned release is called. The lease outlives a
// crashed process by at most ttl. ok is false when another holder has it.
func tryLeaseLock(ctx context.Context, store controllerlease.Store, name string, ttl time.Duration) (func(), bool, error) {
	ttl = controllerlease.ClampTTL(ttl)
	l, ok, err := store.TryAcquire(ctx, name, LeaseHolderID(), ttl)
	if err != nil || !ok {
		return nil, ok, err
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(ttl / 3)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = store.Renew(rctx, l, ttl)
				cancel()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
			rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = store.Release(rctx, l)
		})
	}, true, nil
}
