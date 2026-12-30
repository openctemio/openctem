package migrate

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// ErrUnknownVersions: the database has applied migrations this directory does
// not ship, lowest first: a newer release migrated it.
type ErrUnknownVersions struct{ Versions []int64 }

func (e ErrUnknownVersions) Error() string {
	what := fmt.Sprintf("1 migration this release does not ship (%06d)", e.Versions[0])
	if n := len(e.Versions); n > 1 {
		what = fmt.Sprintf("%d migrations this release does not ship (newest %06d)", n, e.Versions[n-1])
	}
	return "this database has " + what + ": a newer release migrated it, so start that release or a newer one again, " +
		"or restore the backup taken before the upgrade; nothing was changed"
}

// Check refuses a database with an applied migration this directory does not
// ship, with ErrUnknownVersions. It changes nothing and takes no lock.
//
// It is stricter than a run of up, which only reports an unknown version below
// the newest shipped one: a deployment calls it before it re-grants rights with
// this release's rules (db-check before db-roles in deploy/docker-compose.yml),
// and those rules say nothing about what an unknown migration restricted.
// A dirty database and missing migrations are up's business, not this check's.
func Check(ctx context.Context, q queryer, migs []Migration) error {
	t, err := currentTables(ctx, q)
	if err != nil {
		return err
	}
	st, err := readState(ctx, q, t)
	if err != nil {
		return err
	}
	shipped := make(map[int64]bool, len(migs))
	var baseline int64
	for i, m := range migs {
		shipped[m.Version] = true
		if i == 0 && m.Baseline() {
			baseline = m.Version
		}
	}
	applied := maps.Clone(st.Applied)
	if applied == nil {
		applied = map[int64]bool{}
	}
	// The earlier tool records only its highest version, and either tool the
	// version of a migration that failed midway.
	if st.Tracker > 0 && st.Tracker != Fence {
		applied[st.Tracker] = true
	}
	var unknown []int64
	for _, v := range slices.Sorted(maps.Keys(applied)) {
		// Versions up to the baseline were replaced by the baseline file.
		if !shipped[v] && v > baseline {
			unknown = append(unknown, v)
		}
	}
	if len(unknown) > 0 {
		return ErrUnknownVersions{Versions: unknown}
	}
	return nil
}
