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
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// errUnlabeledWrite: an agent's write that runs as a query outside a
// transaction. It could not carry the label, so it is refused; the caller
// runs it in a transaction (DB.Transaction).
var errUnlabeledWrite = errors.New("an AI agent's change must run in a transaction so that it can be labeled")

// labelGuarded are the tables whose rows are labeled, and those whose
// triggers write such rows. TestViaLabel_GuardedTablesFollowTheSchema keeps
// it equal to the schema.
var labelGuarded = func() map[string]bool { //nolint:gochecknoglobals // fixed list
	m := map[string]bool{}
	for _, t := range strings.Fields(`audit_logs finding_activities finding_comments finding_status_approvals
		finding_severity_requests finding_retests remediation_tasks remediation_task_events scan_runs
		scan_approval_requests pentest_retests notifications notification_outbox
		findings pentest_campaign_members`) {
		m[t] = true
	}
	return m
}()

var (
	sqlCommentRe = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/`)
	sqlWriteRe   = regexp.MustCompile(`(?i)\b(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO)\s+(?:public\.)?"?([a-z_][a-z0-9_]*)`)
)

// labelOf is the label of the request or AI agent run ctx belongs to.
func labelOf(ctx context.Context) (vialabel.Label, bool) {
	if l, ok := vialabel.From(ctx); ok {
		return l, true
	}
	if p, ok := aianalysis.ProvenanceFrom(ctx); ok {
		return vialabel.AIAgent(p.TenantID, nil, p.AIAgentID, p.AIAgentName), true
	}
	return vialabel.Label{}, false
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
	if _, err := tx.ExecContext(ctx, `SELECT begin_via_label($1, $2, $3, $4, $5, $6, $7, $8)`,
		l.TenantID.String(), string(l.Kind), person, l.Ref, l.Name, l.Publisher, l.Verified, l.Suggested); err != nil {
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

// refuseUnlabeled refuses a query that writes a labelGuarded table for an
// agent.
func refuseUnlabeled(ctx context.Context, query string) error {
	if _, ok := labelOf(ctx); !ok {
		return nil
	}
	for _, m := range sqlWriteRe.FindAllStringSubmatch(sqlCommentRe.ReplaceAllString(query, " "), -1) {
		if labelGuarded[strings.ToLower(m[1])] {
			return fmt.Errorf("%w (%s)", errUnlabeledWrite, strings.ToLower(m[1]))
		}
	}
	return nil
}
