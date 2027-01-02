package postgres

// The database side of the agent label (docs/architecture/via-label.md):
// a request made by an AI agent or with an API key hands its label to every
// transaction it opens, and triggers write it on the rows. Everything here
// fails closed: a change that cannot be labeled does not happen.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// errUnlabeledWrite: an agent's write that runs as a query outside a
// transaction. It could not carry the label, so it is refused; the caller uses
// DB.WriteRow, DB.WriteRows or DB.Transaction.
var errUnlabeledWrite = errors.New("an AI agent's change must run in a transaction so that it can be labeled")

// labelGuarded are the tables that lead to a labeled row: the labeled ones,
// and those with a trigger that writes one, directly or through other
// functions and triggers. TestViaLabel_GuardFollowsTheSchema keeps it equal to
// the schema.
var labelGuarded = nameSet(`asset_state_history audit_logs finding_activities finding_comments finding_status_approvals
	finding_severity_requests finding_retests remediation_tasks remediation_task_events scan_runs
	scan_approval_requests pentest_retests notifications notification_outbox
	finding_ai_results findings finding_evidence pentest_campaign_members repository_branches finding_branch_occurrences`) //nolint:gochecknoglobals // fixed list

// labelGuardedFuncs are the database functions a statement can call that write
// one of those tables, directly or through another function. The same test
// keeps it equal to the schema.
var labelGuardedFuncs = nameSet(`audit_chain_prune_prefix end_finding_ai_results finding_evidence_bump_version
	flag_single_person_decision_review promote_branch_only_findings refresh_branch_finding_counts`) //nolint:gochecknoglobals // fixed list

func nameSet(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

var (
	sqlCommentRe = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/`)
	sqlCallRe    = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s*\(`)
	sqlWriteRe   = regexp.MustCompile(`(?i)\b(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO)\s+(?:public\.)?"?([a-z_][a-z0-9_]*)`)
)

// labelOf is the label of the request or AI agent run ctx belongs to.
func labelOf(ctx context.Context) (vialabel.Label, bool) {
	if l, ok := vialabel.From(ctx); ok {
		return l, true
	}
	if p, ok := aianalysis.ProvenanceFrom(ctx); ok {
		return runLabel(p), true
	}
	return vialabel.Label{}, false
}

// runLabel is the label of a run: the person who gave the work or, when it
// ran by itself, the person recorded as answering for the agent. A team that
// answers names no person.
func runLabel(p aianalysis.Provenance) vialabel.Label {
	if p.TriggeredBy != nil && !p.TriggeredBy.IsZero() {
		return vialabel.AIAgent(p.TenantID, p.TriggeredBy, p.AIAgentID, p.AIAgentName)
	}
	var responsible *shared.ID
	for _, o := range p.Accountable {
		if o.Kind == aianalysis.OwnerUser && !o.ID.IsZero() {
			id := o.ID
			responsible = &id
			break
		}
	}
	l := vialabel.AIAgent(p.TenantID, responsible, p.AIAgentID, p.AIAgentName)
	l.Automatic = true
	return l
}

// labelTx sets ctx's label for the rest of tx. Without a label it does
// nothing.
func labelTx(ctx context.Context, tx *sql.Tx) error {
	l, ok := labelOf(ctx)
	if !ok {
		return nil
	}
	if !l.Valid() {
		return errors.New("the agent label of this request is incomplete")
	}
	var person any
	if l.PersonID != nil && !l.PersonID.IsZero() {
		person = l.PersonID.String()
	}
	if _, err := tx.ExecContext(ctx, `SELECT begin_via_label($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		l.TenantID.String(), string(l.Kind), person, l.Ref, l.Name, l.Publisher, l.Verified, l.Suggested, l.Automatic); err != nil {
		return fmt.Errorf("set the agent label: %w", err)
	}
	return nil
}

// execLabeled runs one statement in a transaction that carries ctx's label.
func (db *DB) execLabeled(ctx context.Context, query string, args ...any) (res sql.Result, err error) {
	err = db.Transaction(ctx, func(tx *sql.Tx) error {
		res, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// refuseUnlabeled refuses a query on the pool that would write a labeled row
// for an AI agent or an API key.
func refuseUnlabeled(ctx context.Context, query string) error {
	if _, ok := labelOf(ctx); !ok {
		return nil
	}
	if t := guardedTarget(query); t != "" {
		return fmt.Errorf("%w (%s)", errUnlabeledWrite, t)
	}
	return nil
}

// guardedTarget is the labelGuarded table a query writes, or the
// labelGuardedFuncs function it calls ("" when neither).
func guardedTarget(query string) string {
	q := sqlCommentRe.ReplaceAllString(query, " ")
	for _, m := range sqlWriteRe.FindAllStringSubmatch(q, -1) {
		if n := strings.ToLower(m[1]); labelGuarded[n] {
			return n
		}
	}
	for _, m := range sqlCallRe.FindAllStringSubmatch(q, -1) {
		if n := strings.ToLower(m[1]); labelGuardedFuncs[n] {
			return n
		}
	}
	return ""
}

// WrittenRow is the row a writing statement returns (WriteRow).
type WrittenRow struct {
	db    *DB
	ctx   context.Context //nolint:containedctx // used by the one Scan that follows
	query string
	args  []any
}

// WriteRow is QueryRowContext for a statement that writes and returns one row
// (INSERT ... RETURNING, or a SELECT of a function that writes). For an AI
// agent or an API key Scan runs it in a transaction that carries the label;
// otherwise it is QueryRowContext.
func (db *DB) WriteRow(ctx context.Context, query string, args ...any) *WrittenRow {
	return &WrittenRow{db: db, ctx: ctx, query: query, args: args}
}

// Scan runs the statement and reads its row.
func (w *WrittenRow) Scan(dest ...any) error {
	if _, ok := labelOf(w.ctx); !ok {
		return w.db.QueryRowContext(w.ctx, w.query, w.args...).Scan(dest...)
	}
	return w.db.Transaction(w.ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(w.ctx, w.query, w.args...).Scan(dest...)
	})
}

// WrittenRows are the rows a writing statement returns (WriteRows).
type WrittenRows struct {
	*sql.Rows
	tx *sql.Tx // nil without a label
}

// WriteRows is QueryContext for a statement that writes and returns rows. For
// an AI agent or an API key it runs in a transaction that carries the label.
// Call Err once after the loop, as with any rows: it commits. Close without it
// rolls back, so a caller that forgets it writes nothing.
func (db *DB) WriteRows(ctx context.Context, query string, args ...any) (*WrittenRows, error) {
	if _, ok := labelOf(ctx); !ok {
		rows, err := db.QueryContext(ctx, query, args...) //nolint:rowserrcheck // the caller calls WrittenRows.Err
		if err != nil {
			return nil, err
		}
		return &WrittenRows{Rows: rows}, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query, args...) //nolint:rowserrcheck // the caller calls WrittenRows.Err
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return &WrittenRows{Rows: rows, tx: tx}, nil
}

// Err is the error of the iteration, or of the commit that ends it.
func (w *WrittenRows) Err() error {
	err := w.Rows.Err()
	if w.tx == nil {
		return err
	}
	tx := w.tx
	w.tx = nil
	_ = w.Rows.Close()
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Close ends the rows; without a call of Err before it the statement is
// rolled back.
func (w *WrittenRows) Close() error {
	err := w.Rows.Close()
	if w.tx != nil {
		_ = w.tx.Rollback()
		w.tx = nil
	}
	return err
}
