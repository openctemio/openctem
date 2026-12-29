package main

import (
	"context"
	"database/sql"
	_ "embed"
	"time"
)

// Before an upgrade changes anything it says what the new priority model will
// do (docs/architecture/scoring-versions.md, "Counted before the upgrade").

//go:embed priority_model_3.sql
var priorityModelSQL string

// priorityModelLimit bounds the count: 480,000 open findings took under 10 s.
const priorityModelLimit = 30 * time.Second

// priorityModelNotice prints the moves the priority model 3 will make. It
// reads only and never fails the upgrade. It says nothing on a database
// without findings tables or one the model already runs on.
func priorityModelNotice(ctx context.Context, db *sql.DB, limit time.Duration, logf func(string, ...any)) {
	var installed, known bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.findings') IS NOT NULL, to_regclass('public.scoring_changes') IS NOT NULL`).
		Scan(&installed, &known); err != nil || !installed {
		return // no database to upgrade; a broken connection is the migration's own error
	}
	if known {
		var runs bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scoring_changes
			WHERE kind = 'finding_priority' AND source = 'platform_model' AND model_version >= 3)`).Scan(&runs); err == nil && runs {
			return
		}
	}
	logf("priorities: from this version on, an asset that was reached from the internet counts as reachable")
	n, moves, err := countPriorityModel(ctx, db, limit)
	if err != nil {
		// The error can quote the database; the log of an upgrade is passed around.
		logf("  what changes could not be counted beforehand; the upgrade goes on, and each organization gets a summary")
		return
	}
	if len(moves) == 0 {
		logf("  no open finding changes its priority")
	}
	for _, m := range moves {
		logf("  %s to %s: %d open findings", m.from, m.to, m.n)
	}
	if len(moves) > 0 {
		logf("  in %d organizations; %d due dates move earlier, %d findings without a due date get one, counted from today",
			n["organizations"], n["earlier"], n["first"])
	}
	if n["rule"] > 0 {
		logf("  not counted: %d findings whose priority a rule of the organization sets", n["rule"])
	}
}

type classMove struct {
	from, to string
	n        int64
}

func countPriorityModel(ctx context.Context, db *sql.DB, limit time.Duration) (map[string]int64, []classMove, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '2s'; SET LOCAL jit = off`); err != nil {
		return nil, nil, err
	}
	rows, err := tx.QueryContext(ctx, priorityModelSQL)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	counts := map[string]int64{}
	var moves []classMove
	for rows.Next() {
		var (
			kind string
			m    classMove
		)
		if err := rows.Scan(&kind, &m.from, &m.to, &m.n); err != nil {
			return nil, nil, err
		}
		if kind == "move" {
			moves = append(moves, m)
		} else {
			counts[kind] = m.n
		}
	}
	return counts, moves, rows.Err()
}
