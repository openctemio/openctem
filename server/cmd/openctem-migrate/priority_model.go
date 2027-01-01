package main

import (
	"context"
	"database/sql"
	_ "embed"
	"strings"
	"time"
)

// Before an upgrade changes anything it says what the new priority model will
// do (docs/architecture/scoring-versions.md, "Counted before the upgrade").

//go:embed priority_model_3.sql
var priorityModelSQL string

// priorityModelLimit bounds the count: 480,000 open findings took under 10 s.
const priorityModelLimit = 30 * time.Second

// priorityModelTables are the tables priority_model_3.sql reads. A database
// older than one of them has nothing to count; asking first keeps the
// database's own log free of an error an upgrade does not have.
var priorityModelTables = []string{
	"asset_attributions", "asset_owners", "asset_relationships", "assets", "business_service_assets", "business_services",
	"business_unit_members", "business_units", "compensating_control_assets", "compensating_controls", "findings", "groups",
	"sla_policies", "tenant_members", "tenants", "threat_model_threats",
}

// priorityModelNotice prints the moves the priority model 3 will make. It
// reads only and never fails the upgrade. It says nothing on a database
// without findings tables or one the model already runs on.
func priorityModelNotice(ctx context.Context, db *sql.DB, limit time.Duration, logf func(string, ...any)) {
	var installed, known, countable bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.findings') IS NOT NULL, to_regclass('public.scoring_changes') IS NOT NULL,
			(SELECT bool_and(to_regclass('public.' || t) IS NOT NULL) FROM unnest(string_to_array($1, ',')) t)`,
		strings.Join(priorityModelTables, ",")).Scan(&installed, &known, &countable); err != nil || !installed {
		return // no database to upgrade; a broken connection is the migration's own error
	}
	if known {
		var runs bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM public.scoring_changes
			WHERE kind = 'finding_priority' AND source = 'platform_model' AND model_version >= 3)`).Scan(&runs); err == nil && runs {
			return
		}
	}
	logf("priorities: from this version on, an asset that was reached from the internet counts as reachable")
	if !countable {
		logf("  nothing to check beforehand: this database is older than what the count reads; each organization gets a summary")
		return
	}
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
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '2s'; SET LOCAL jit = off; SET LOCAL search_path = public, pg_catalog`); err != nil {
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
