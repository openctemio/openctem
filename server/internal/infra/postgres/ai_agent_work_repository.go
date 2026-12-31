package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// AIAgentWorkRepository stores the work people give to the AI agents they
// connected (docs/specs/agent-work.md): rows of ai_runs with executor external,
// each with one row of ai_run_handoffs.
//
// Order of locks, for every writer: the sign-ins of the application, the lock of
// person and application, the application itself, the rows of ai_run_handoffs,
// those of ai_runs. A writer
// that ends work of several people at once passes over rows somebody else holds,
// so none of them waits for another in a circle.
type AIAgentWorkRepository struct {
	db    *DB
	queue *AIWorkQueue
}

// NewAIAgentWorkRepository returns the repository.
func NewAIAgentWorkRepository(db *DB) *AIAgentWorkRepository {
	return &AIAgentWorkRepository{db: db, queue: NewAIWorkQueue(db)}
}

var _ aiagentwork.Repository = (*AIAgentWorkRepository)(nil)

const (
	inFlightAIRun = `r.status IN ('queued', 'running', 'waiting_tool', 'waiting_approval') AND NOT r.shadow`
	// silentAIAgentWork is work of an application that has not shown for an hour
	// that it is there: nobody took it, and it asked for no other work.
	silentAIAgentWork = `(r.executor = 'external' AND r.status = 'queued' AND h.open
		AND GREATEST(r.created_at, h.last_seen_at, w.last_work_call_at) < now() - interval '1 hour')`
	// aiAgentWorkOf joins a run with its row and with the connection it belongs to.
	aiAgentWorkOf = ` LEFT JOIN ai_run_handoffs h ON h.run_id = r.id AND h.tenant_id = r.tenant_id
		LEFT JOIN mcp_connection_work w ON w.tenant_id = h.tenant_id AND w.person_id = h.person_id AND w.client_ref = h.client_ref`
	// aiAgentChecks are the findings a connected agent checks, an independent look
	// aside, unless that agent has gone silent.
	aiAgentChecks = `r.subject_type = 'finding' AND r.use_case = 'triage' AND r.executor = 'external' AND NOT r.independent AND ` + inFlightAIRun + `
		AND NOT COALESCE(` + silentAIAgentWork + `, false)`
	// workSignIns are the live sign-ins of person $2 with application $3 in
	// organization $1.
	workSignIns = ` FROM mcp_oauth_grants g JOIN users u ON u.id = g.user_id JOIN mcp_oauth_clients c ON c.id = g.client_ref
		WHERE g.tenant_id = $1 AND g.user_id = $2 AND g.client_ref = $3 AND g.revoked_at IS NULL AND g.expires_at > now() AND c.blocked_at IS NULL`
)

func (r *AIAgentWorkRepository) inTx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("agent work: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("agent work: %w", err)
	}
	return nil
}

// lockAIAgentWorkOf is the lock of one person and one application. The trigger on
// mcp_oauth_grants takes the same one when a connection ends.
func lockAIAgentWorkOf(ctx context.Context, tx *sql.Tx, tenant, person, client shared.ID) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-work:' || $1::text || ':' || $2::text || ':' || $3::text, 0))`,
		tenant.String(), person.String(), client.String())
	return err
}

// endAIAgentWork ends the open work which selects. $1 is the organization, $2 the
// reason; the other arguments are the caller's. What ends by a person is ended by
// its giver, unless the caller stores somebody else.
func endAIAgentWork(ctx context.Context, tx execer, which string, tenant shared.ID, why aiagentwork.StopReason, args ...any) (int, error) {
	res, err := tx.ExecContext(ctx, `
		WITH mine AS (
			SELECT h.run_id FROM ai_run_handoffs h WHERE h.tenant_id = $1 AND h.open AND `+which+`),
		ended AS (
			UPDATE ai_run_handoffs h SET open = false, stop_reason = $2::text, audit_due = true,
				stopped_by = CASE WHEN $2::text = 'by_person' THEN h.person_id END FROM mine
			WHERE h.run_id = mine.run_id AND h.tenant_id = $1 AND h.open RETURNING h.run_id)
		UPDATE ai_runs r SET status = 'canceled', error_code = $2::text, completed_at = now(), updated_at = now()
		FROM ended WHERE r.id = ended.run_id AND r.tenant_id = $1`, append([]any{tenant.String(), string(why)}, args...)...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func kindStrings(kinds []aiagentwork.Kind) []string {
	out := make([]string, len(kinds))
	for i, k := range kinds {
		out[i] = string(k)
	}
	return out
}

// connectionWorkColumns are what scanConnectionWork reads; the last one counts
// the open work of the connection.
const connectionWorkColumns = `w.client_ref::text, w.agreed_kinds, w.agreed_at, w.declared,
	(SELECT count(*) FROM ai_run_handoffs h WHERE h.tenant_id = w.tenant_id AND h.person_id = w.person_id AND h.client_ref = w.client_ref AND h.open)`

func scanConnectionWork(row rowScanner) (aiagentwork.Connection, error) {
	var (
		c        aiagentwork.Connection
		client   string
		agreed   []string
		at       sql.NullTime
		declared []byte
	)
	if err := row.Scan(&client, pq.Array(&agreed), &at, &declared, &c.Open); err != nil {
		return c, err
	}
	var err error
	if c.Client, err = shared.IDFromString(client); err != nil {
		return c, err
	}
	if c.Agreed, err = aiagentwork.ParseKinds(agreed); err != nil {
		return c, err
	}
	c.AgreedAt = at.Time
	if declared != nil {
		err = json.Unmarshal(declared, &c.Declared)
	}
	return c, err
}

// Connections implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) Connections(ctx context.Context, tenant, person shared.ID) (map[shared.ID]aiagentwork.Connection, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+connectionWorkColumns+`
		FROM mcp_connection_work w WHERE w.tenant_id = $1 AND w.person_id = $2`, tenant.String(), person.String())
	if err != nil {
		return nil, fmt.Errorf("agent work: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]aiagentwork.Connection{}
	for rows.Next() {
		c, err := scanConnectionWork(rows)
		if err != nil {
			return nil, fmt.Errorf("agent work: %w", err)
		}
		out[c.Client] = c
	}
	return out, rows.Err()
}

// Agree implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) Agree(ctx context.Context, tenant, person, client shared.ID, kinds []aiagentwork.Kind, live bool) (changed bool, err error) {
	for range 5 {
		changed, err = r.agreeOnce(ctx, tenant, person, client, kinds, live)
		if !errors.Is(err, errLateSignIn) {
			break
		}
	}
	if err != nil && !errors.Is(err, aiagentwork.ErrNotConnected) {
		err = fmt.Errorf("agree to agent work: %w", err)
	}
	return changed, err
}

var errLateSignIn = errors.New("another sign-in was finished in the same moment")

func (r *AIAgentWorkRepository) agreeOnce(ctx context.Context, tenant, person, client shared.ID, kinds []aiagentwork.Kind, live bool) (changed bool, err error) {
	key := []any{tenant.String(), person.String(), client.String()}
	err = r.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT g.id::text`+workSignIns+` ORDER BY g.id FOR UPDATE OF g`, key...)
		if err != nil {
			return err
		}
		grants, err := scanStrings(rows)
		if err != nil {
			return err
		}
		if live && len(grants) == 0 {
			return aiagentwork.ErrNotConnected
		}
		if err := lockAIAgentWorkOf(ctx, tx, tenant, person, client); err != nil {
			return err
		}
		// A sign-in finished while this waited for the lock is one more to change.
		var late bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1`+workSignIns+` AND NOT g.id = ANY($4::uuid[]))`, append(key[:3:3], pq.Array(grants))...).Scan(&late); err != nil {
			return err
		}
		if late {
			return errLateSignIn
		}
		names := kindStrings(kinds)
		res, err := tx.ExecContext(ctx, `
			INSERT INTO mcp_connection_work AS w (tenant_id, person_id, client_ref, agreed_kinds, agreed_at) VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (tenant_id, person_id, client_ref) DO UPDATE SET agreed_kinds = EXCLUDED.agreed_kinds, agreed_at = now()
			WHERE w.agreed_at IS NULL OR w.agreed_kinds IS DISTINCT FROM EXCLUDED.agreed_kinds`, append(key, pq.Array(names))...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		changed = n > 0
		scope := string(mcpoauth.ScopeWorkTake)
		if len(kinds) > 0 {
			_, err = tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET scopes = array_append(scopes, $3)
				WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND NOT scopes @> ARRAY[$3]::text[]`, tenant.String(), pq.Array(grants), scope)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET scopes = array_remove(scopes, $3)
				WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND scopes @> ARRAY[$3]::text[]`, tenant.String(), pq.Array(grants), scope)
		}
		if err != nil {
			return err
		}
		_, err = endAIAgentWork(ctx, tx, `h.person_id = $3 AND h.client_ref = $4 AND NOT h.kind = ANY($5)`, tenant, aiagentwork.StoppedByPerson,
			person.String(), client.String(), pq.Array(names))
		return err
	})
	return changed, err
}

// storeAIAgentWorkScope puts the scope for work on a sign-in whose person agreed
// to a kind of it, and takes it off any other: what the sign-in was allowed with
// may be older than their last word. SECURITY: a sign-in allowed without work
// (had is false) gets it only when they agreed after that, so an older agreement
// adds nothing to a connection that only reads. The caller holds the row of the
// sign-in. It returns the scopes stored.
func storeAIAgentWorkScope(ctx context.Context, tx *sql.Tx, tenant shared.ID, grant string, had bool) ([]mcpoauth.Scope, error) {
	var person, client string
	if err := tx.QueryRowContext(ctx, `SELECT user_id::text, client_ref::text FROM mcp_oauth_grants WHERE tenant_id = $1 AND id = $2`,
		tenant.String(), grant).Scan(&person, &client); err != nil {
		return nil, fmt.Errorf("scope for agent work: %w", err)
	}
	if err := lockAIAgentWorkOf(ctx, tx, tenant, shared.MustIDFromString(person), shared.MustIDFromString(client)); err != nil {
		return nil, fmt.Errorf("scope for agent work: %w", err)
	}
	var scopes []string
	if err := tx.QueryRowContext(ctx, `
		UPDATE mcp_oauth_grants g SET scopes = array_remove(g.scopes, $3::text) || CASE WHEN EXISTS (
			SELECT 1 FROM mcp_connection_work w WHERE w.tenant_id = g.tenant_id AND w.person_id = g.user_id AND w.client_ref = g.client_ref AND w.agreed_kinds <> '{}'
			   AND ($4 OR w.agreed_at > COALESCE(g.approved_at, g.created_at)))
			THEN ARRAY[$3::text] ELSE '{}'::text[] END
		WHERE g.tenant_id = $1 AND g.id = $2 RETURNING g.scopes`, tenant.String(), grant, string(mcpoauth.ScopeWorkTake), had).Scan(pq.Array(&scopes)); err != nil {
		return nil, fmt.Errorf("scope for agent work: %w", err)
	}
	return toScopes(scopes), nil
}

func scanStrings(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Describe implements aiagentwork.Repository. The calls of an hour are counted on
// the row, so they hold over every server.
func (r *AIAgentWorkRepository) Describe(ctx context.Context, tenant, person, client shared.ID, version string, skills map[aiagentwork.Kind]aiagentwork.Skill) (c aiagentwork.Connection, changed bool, err error) {
	declared, err := json.Marshal(skills)
	if err != nil {
		return c, false, err
	}
	key := []any{tenant.String(), person.String(), client.String()}
	err = r.inTx(ctx, func(tx *sql.Tx) error {
		var calls int
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO mcp_connection_work AS w (tenant_id, person_id, client_ref, described_since, described_count) VALUES ($1, $2, $3, now(), 1)
			ON CONFLICT (tenant_id, person_id, client_ref) DO UPDATE SET
				described_since = CASE WHEN w.described_since > now() - make_interval(secs => $4) THEN w.described_since ELSE now() END,
				described_count = CASE WHEN w.described_since > now() - make_interval(secs => $4) THEN LEAST(w.described_count + 1, $5 + 1) ELSE 1 END
			RETURNING described_count`, append(key, aiagentwork.DescribeWindow.Seconds(), aiagentwork.MaxDescribeCalls)...).Scan(&calls); err != nil {
			return err
		}
		if calls > aiagentwork.MaxDescribeCalls {
			return aiagentwork.ErrDescribedTooOften
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE mcp_connection_work w SET declared = $4::jsonb, declared_version = $5::text, declared_at = now()
			WHERE w.tenant_id = $1 AND w.person_id = $2 AND w.client_ref = $3
			  AND (w.declared IS DISTINCT FROM $4::jsonb OR w.declared_version <> $5::text)`, append(key, string(declared), version)...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		changed = n > 0
		c, err = scanConnectionWork(tx.QueryRowContext(ctx, `SELECT `+connectionWorkColumns+` FROM mcp_connection_work w
			WHERE w.tenant_id = $1 AND w.person_id = $2 AND w.client_ref = $3`, key...))
		return err
	})
	if err != nil && !errors.Is(err, aiagentwork.ErrDescribedTooOften) {
		err = fmt.Errorf("describe an agent: %w", err)
	}
	return c, changed, err
}

// Facts implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) Facts(ctx context.Context, tenant shared.ID, ids []shared.ID) (map[shared.ID]aiagentwork.FindingFacts, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text, f.source, f.status, f.asset_out_of_scope, f.pentest_campaign_id IS NOT NULL
		FROM findings f WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`, tenant.String(), checkIDs(ids))
	if err != nil {
		return nil, fmt.Errorf("agent work: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]aiagentwork.FindingFacts{}
	for rows.Next() {
		var (
			id, source, status string
			f                  aiagentwork.FindingFacts
		)
		if err := rows.Scan(&id, &source, &status, &f.OutOfScope, &f.Campaign); err != nil {
			return nil, err
		}
		f.Source, f.Status = vulnerability.FindingSource(source), vulnerability.FindingStatus(status)
		fid, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		out[fid] = f
	}
	return out, rows.Err()
}

// takerRow is an agent on a finding, with what decides whether it makes room.
type takerRow struct {
	aiagentwork.Taker
	client      shared.ID
	silent      bool
	independent bool
}

// onFinding is who is on a finding: at most one agent, and one independent look.
type onFinding struct{ first, second *takerRow }

// aiAgentsOn reads who is on each finding for this kind of work.
func aiAgentsOn(ctx context.Context, tx *sql.Tx, tenant shared.ID, kind aiagentwork.Kind, findings []shared.ID) (map[shared.ID]onFinding, error) {
	q := `SELECT r.subject_id::text, r.id::text, r.independent, r.executor <> 'external', COALESCE(h.person_id::text, ''), COALESCE(h.client_ref::text, ''),
		       COALESCE(u.name, ''), COALESCE(h.ai_agent_name, a.name, ''), r.created_at, COALESCE(` + silentAIAgentWork + `, false)
		FROM ai_runs r` + aiAgentWorkOf + `
		LEFT JOIN users u ON u.id = h.person_id
		LEFT JOIN users a ON a.id = r.ai_agent_id
		WHERE r.tenant_id = $1 AND r.subject_type = 'finding' AND r.subject_id = ANY($2::uuid[]) AND r.use_case = $3 AND ` + inFlightAIRun
	if kind == aiagentwork.KindCheck {
		// The built-in check has a queue of its own.
		q += `
		UNION ALL
		SELECT t.finding_id::text, t.id::text, false, true, '', '', '', '', t.requested_at, false
		FROM ai_triage_results t WHERE t.tenant_id = $1 AND t.finding_id = ANY($2::uuid[]) AND t.status IN ('pending', 'processing')`
	}
	rows, err := tx.QueryContext(ctx, q, tenant.String(), checkIDs(findings), kind.UseCase())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[shared.ID]onFinding{}
	for rows.Next() {
		var (
			t                             takerRow
			finding, work, person, client string
		)
		if err := rows.Scan(&finding, &work, &t.independent, &t.BuiltIn, &person, &client, &t.GivenByName, &t.AIAgentName, &t.Since, &t.silent); err != nil {
			return nil, err
		}
		fid, err := shared.IDFromString(finding)
		if err != nil {
			return nil, err
		}
		if t.Work, err = shared.IDFromString(work); err != nil {
			return nil, err
		}
		if person != "" {
			t.GivenBy = shared.MustIDFromString(person)
		}
		if client != "" {
			t.client = shared.MustIDFromString(client)
		}
		on := out[fid]
		if t.independent {
			on.second = &t
		} else if on.first == nil || on.first.silent {
			on.first = &t
		}
		out[fid] = on
	}
	return out, rows.Err()
}

// decide says what a gift does with a finding. replace is the silent work it
// takes the place of; independent is how the new run is stored.
func (on onFinding) decide(g aiagentwork.Gift) (out aiagentwork.Given, replace *takerRow, independent bool) {
	for _, t := range []*takerRow{on.first, on.second} {
		if t != nil && !t.BuiltIn && t.GivenBy == g.Person && t.client == g.Client {
			return aiagentwork.Given{Outcome: aiagentwork.OutcomeAlreadyOpen, Work: t.Work}, nil, false
		}
	}
	made := aiagentwork.Given{Outcome: aiagentwork.OutcomeMade}
	switch {
	case on.first == nil:
		return made, nil, false
	case on.first.silent:
		return made, on.first, false
	}
	// A second look by the application that is on it already is none.
	possible := on.first.BuiltIn || on.first.client != g.Client
	if g.Independent && possible {
		switch {
		case on.second == nil:
			return made, nil, true
		case on.second.silent:
			return made, on.second, true
		}
		return aiagentwork.Given{Outcome: aiagentwork.OutcomeBusy, Taker: &on.second.Taker}, nil, false
	}
	return aiagentwork.Given{Outcome: aiagentwork.OutcomeBusy, Taker: &on.first.Taker,
		IndependentPossible: possible && (on.second == nil || on.second.silent)}, nil, false
}

// Give implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) Give(ctx context.Context, g aiagentwork.Gift) ([]aiagentwork.Given, error) {
	if len(g.Findings) == 0 {
		return nil, nil
	}
	done := map[shared.ID]aiagentwork.Given{}
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		// The built-in checks take the first lock too, so the two never start
		// on one finding side by side.
		if err := lockAIQueueOf(ctx, tx, g.Tenant); err != nil {
			return err
		}
		if err := lockAIAgentWorkOf(ctx, tx, g.Tenant, g.Person, g.Client); err != nil {
			return err
		}
		open, err := r.mayGive(ctx, tx, g)
		if err != nil {
			return err
		}
		// A second round looks again: what appeared between the first look and
		// the insert came from a writer without the lock.
		left := g.Findings
		for round := 0; len(left) > 0 && round < 2; round++ {
			on, err := aiAgentsOn(ctx, tx, g.Tenant, g.Kind, left)
			if err != nil {
				return err
			}
			if left, err = r.giveRound(ctx, tx, g, left, on, open, done); err != nil {
				return err
			}
		}
		for _, f := range left {
			done[f] = aiagentwork.Given{Finding: f, Outcome: aiagentwork.OutcomeBusy, Taker: &aiagentwork.Taker{BuiltIn: true, Since: time.Now()}}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, aiagentwork.ErrNotConnected) || errors.Is(err, aiagentwork.ErrKindNotAgreed) || errors.Is(err, aiagentwork.ErrTooMuchOpen) {
			return nil, err
		}
		return nil, fmt.Errorf("give agent work: %w", err)
	}
	out := make([]aiagentwork.Given, len(g.Findings))
	for i, f := range g.Findings {
		out[i] = done[f]
	}
	return out, nil
}

// mayGive asks under the lock what may have changed since the person looked, and
// returns how much work the connection has. An application whose connections all
// only read is given nothing: none of them could take it.
func (r *AIAgentWorkRepository) mayGive(ctx context.Context, tx *sql.Tx, g aiagentwork.Gift) (open int, err error) {
	// Held until the end: blocking the application waits for this giving, and
	// then ends what it gave.
	var there bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM mcp_oauth_clients WHERE id = $1 AND blocked_at IS NULL AND (tenant_id IS NULL OR tenant_id = $2) FOR SHARE`,
		g.Client.String(), g.Tenant.String()).Scan(&there)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, aiagentwork.ErrNotConnected
	}
	if err != nil {
		return 0, err
	}
	key := append(make([]any, 0, 4), g.Tenant.String(), g.Person.String(), g.Client.String())
	var live, agreed bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1`+workSignIns+` AND NOT `+approvedBeforeChange("g")+`),
		       EXISTS (SELECT 1 FROM mcp_connection_work w WHERE w.tenant_id = $1 AND w.person_id = $2 AND w.client_ref = $3 AND $4 = ANY(w.agreed_kinds))
		         AND EXISTS (SELECT 1`+workSignIns+` AND g.scopes @> ARRAY['`+string(mcpoauth.ScopeWorkTake)+`']),
		       (SELECT count(*) FROM ai_run_handoffs h WHERE h.tenant_id = $1 AND h.person_id = $2 AND h.client_ref = $3 AND h.open)`,
		append(key, string(g.Kind))...).Scan(&live, &agreed, &open)
	switch {
	case err != nil:
		return 0, err
	case !live:
		return 0, aiagentwork.ErrNotConnected
	case !agreed:
		return 0, aiagentwork.ErrKindNotAgreed
	}
	return open, nil
}

// giveRound decides about findings and stores what is new. It returns those
// another writer was faster with.
func (r *AIAgentWorkRepository) giveRound(ctx context.Context, tx *sql.Tx, g aiagentwork.Gift, findings []shared.ID, on map[shared.ID]onFinding, open int, done map[shared.ID]aiagentwork.Given) ([]shared.ID, error) {
	var (
		runs, subjects []string
		alone          []bool
		old, by        []string
		again          []shared.ID
	)
	type made struct {
		finding shared.ID
		run     shared.ID
	}
	var tries []made
	replaced := map[shared.ID]*takerRow{}
	for _, f := range findings {
		out, replace, independent := on[f].decide(g)
		out.Finding = f
		if out.Outcome != aiagentwork.OutcomeMade {
			done[f] = out
			continue
		}
		run := shared.NewID()
		tries = append(tries, made{f, run})
		runs, subjects, alone = append(runs, run.String()), append(subjects, f.String()), append(alone, independent)
		if replace != nil {
			replaced[f] = replace
			old, by = append(old, replace.Work.String()), append(by, run.String())
		}
	}
	if len(tries) == 0 {
		return nil, nil
	}
	already := 0
	for _, d := range done {
		if d.Outcome == aiagentwork.OutcomeMade {
			already++
		}
	}
	if open+already+len(tries) > aiagentwork.MaxOpen {
		return nil, aiagentwork.ErrTooMuchOpen
	}
	freed, err := replaceSilentWork(ctx, tx, g.Tenant, old, by)
	if err != nil {
		return nil, err
	}
	stored, err := insertAIAgentWork(ctx, tx, g, runs, subjects, alone)
	if err != nil {
		return nil, err
	}
	for _, t := range tries {
		if stored[t.run.String()] {
			done[t.finding] = aiagentwork.Given{Finding: t.finding, Outcome: aiagentwork.OutcomeMade, Work: t.run}
			continue
		}
		if o := replaced[t.finding]; o != nil && !freed[o.Work.String()] {
			// Somebody is just doing something with the silent work.
			done[t.finding] = aiagentwork.Given{Finding: t.finding, Outcome: aiagentwork.OutcomeBusy, Taker: &o.Taker, IndependentPossible: false}
			continue
		}
		again = append(again, t.finding)
	}
	return again, nil
}

// replaceSilentWork ends silent work for other work. A row somebody
// holds right now shows a sign of life: it is passed over, and so is one that
// got a sign of life since the caller looked.
func replaceSilentWork(ctx context.Context, tx *sql.Tx, tenant shared.ID, old, by []string) (map[string]bool, error) {
	freed := map[string]bool{}
	if len(old) == 0 {
		return freed, nil
	}
	rows, err := tx.QueryContext(ctx, `
		WITH free AS (
			SELECT h.run_id FROM ai_run_handoffs h JOIN ai_runs r ON r.id = h.run_id AND r.tenant_id = h.tenant_id
			LEFT JOIN mcp_connection_work w ON w.tenant_id = h.tenant_id AND w.person_id = h.person_id AND w.client_ref = h.client_ref
			WHERE h.tenant_id = $1 AND h.run_id = ANY($2::uuid[]) AND `+silentAIAgentWork+` FOR UPDATE OF h SKIP LOCKED),
		ended AS (
			UPDATE ai_run_handoffs h SET open = false, stop_reason = $4::text, audit_due = true, replaced_by = n.new, tell_giver = h.person_id IS NOT NULL
			FROM free, (SELECT unnest($2::uuid[]) AS old, unnest($3::uuid[]) AS new) n
			WHERE h.tenant_id = $1 AND h.run_id = free.run_id AND n.old = h.run_id RETURNING h.run_id)
		UPDATE ai_runs r SET status = 'canceled', error_code = $4::text, completed_at = now(), updated_at = now()
		FROM ended WHERE r.id = ended.run_id AND r.tenant_id = $1 RETURNING r.id::text`,
		tenant.String(), pq.Array(old), pq.Array(by), string(aiagentwork.StoppedGivenToOther))
	if err != nil {
		return nil, err
	}
	ids, err := scanStrings(rows)
	for _, id := range ids {
		freed[id] = true
	}
	return freed, err
}

// insertAIAgentWork stores new work and returns the runs that were stored: the
// indexes on ai_runs refuse one where another agent is already.
func insertAIAgentWork(ctx context.Context, tx *sql.Tx, g aiagentwork.Gift, runs, subjects []string, alone []bool) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `
		INSERT INTO ai_runs (id, tenant_id, use_case, kind, subject_type, subject_id, executor, status, data_class, triggered_by, trigger, accountable, independent)
		SELECT n.id, $1::uuid, $2::text, $3::text, 'finding', n.finding, 'external', 'queued', 'internal', $4::uuid, 'on_demand',
		       jsonb_build_array(jsonb_build_object('kind', 'user', 'id', $4::uuid, 'name', '')), n.alone
		FROM (SELECT unnest($5::uuid[]) AS id, unnest($6::uuid[]) AS finding, unnest($7::boolean[]) AS alone) n
		ON CONFLICT DO NOTHING RETURNING id::text`,
		g.Tenant.String(), g.Kind.UseCase(), g.Kind.RunKind(), g.Person.String(), pq.Array(runs), pq.Array(subjects), pq.Array(alone))
	if err != nil {
		return nil, err
	}
	ids, err := scanStrings(rows)
	if err != nil {
		return nil, err
	}
	var due any
	if g.DueOn != nil {
		due = g.DueOn.Format(time.DateOnly)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ai_run_handoffs (run_id, tenant_id, person_id, client_ref, ai_agent_name, finding_id, kind, batch_id, note, due_on)
		SELECT r.id, r.tenant_id, $3::uuid, $4::uuid, left($5::text, 255), r.subject_id, $6::text, $7::uuid, $8::text, $9::date
		FROM ai_runs r WHERE r.tenant_id = $1 AND r.id = ANY($2::uuid[])`,
		g.Tenant.String(), pq.Array(ids), g.Person.String(), g.Client.String(), g.AIAgentName, string(g.Kind), g.Batch.String(), g.Note, due); err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// maxWorkOfFinding bounds the work a finding shows; older work stays stored.
const maxWorkOfFinding = 50

// OfFinding implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) OfFinding(ctx context.Context, tenant, finding shared.ID) ([]aiagentwork.Work, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT r.id::text, h.batch_id::text, h.kind, r.status, COALESCE(h.stop_reason, ''), h.ai_agent_name, COALESCE(h.person_id::text, ''),
		       COALESCE(u.name, ''), h.note, h.due_on, r.independent, r.created_at, r.completed_at, COALESCE(h.replaced_by::text, '')
		FROM ai_run_handoffs h JOIN ai_runs r ON r.id = h.run_id AND r.tenant_id = h.tenant_id
		LEFT JOIN users u ON u.id = h.person_id
		WHERE h.tenant_id = $1 AND h.finding_id = $2 ORDER BY h.created_at DESC, h.run_id DESC LIMIT $3`,
		tenant.String(), finding.String(), maxWorkOfFinding)
	if err != nil {
		return nil, fmt.Errorf("agent work: %w", err)
	}
	defer rows.Close()
	out := []aiagentwork.Work{}
	for rows.Next() {
		var (
			w                             = aiagentwork.Work{Finding: finding}
			id, batch, person, replacedBy string
			due, ended                    sql.NullTime
		)
		if err := rows.Scan(&id, &batch, &w.Kind, &w.Status, &w.StopReason, &w.AIAgentName, &person, &w.GivenByName, &w.Note, &due,
			&w.Independent, &w.CreatedAt, &ended, &replacedBy); err != nil {
			return nil, fmt.Errorf("agent work: %w", err)
		}
		w.ID, w.Batch = shared.MustIDFromString(id), shared.MustIDFromString(batch)
		if person != "" {
			w.GivenBy = shared.MustIDFromString(person)
		}
		if replacedBy != "" {
			w.ReplacedBy = shared.MustIDFromString(replacedBy)
		}
		w.DueOn, w.EndedAt = timePtr(due), timePtr(ended)
		out = append(out, w)
	}
	return out, rows.Err()
}

// Stop implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) Stop(ctx context.Context, tenant, work, by shared.ID, anybodys bool) (stopped bool, err error) {
	err = r.inTx(ctx, func(tx *sql.Tx) error {
		var there bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_run_handoffs h WHERE h.tenant_id = $1 AND h.run_id = $2 AND ($4 OR h.person_id = $3))`,
			tenant.String(), work.String(), by.String(), anybodys).Scan(&there); err != nil {
			return err
		}
		if !there {
			return aiagentwork.ErrNotFound
		}
		n, err := endAIAgentWork(ctx, tx, `h.run_id = $3`, tenant, aiagentwork.StoppedByPerson, work.String())
		if err != nil || n == 0 {
			return err
		}
		stopped = true
		_, err = tx.ExecContext(ctx, `UPDATE ai_run_handoffs SET stopped_by = $3 WHERE tenant_id = $1 AND run_id = $2`, tenant.String(), work.String(), by.String())
		return err
	})
	if err != nil {
		if !errors.Is(err, aiagentwork.ErrNotFound) {
			err = fmt.Errorf("stop agent work: %w", err)
		}
		return false, err
	}
	return stopped, nil
}

// StopRecorded implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) StopRecorded(ctx context.Context, tenant, work shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE ai_run_handoffs SET audit_due = false WHERE tenant_id = $1 AND run_id = $2 AND audit_due`,
		tenant.String(), work.String()); err != nil {
		return fmt.Errorf("record stopped agent work: %w", err)
	}
	return nil
}

// OpenClients implements aiagentwork.Repository. It reads every organization on
// purpose: the sweep asks the policy of each about its own applications.
func (r *AIAgentWorkRepository) OpenClients(ctx context.Context) (map[shared.ID][]mcpoauth.Client, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT h.tenant_id::text FROM ai_run_handoffs h WHERE h.open AND h.client_ref IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("agent work: %w", err)
	}
	tenants, err := scanStrings(rows)
	if err != nil {
		return nil, fmt.Errorf("agent work: %w", err)
	}
	out := make(map[shared.ID][]mcpoauth.Client, len(tenants))
	for _, t := range tenants {
		if out[shared.MustIDFromString(t)], err = r.openClientsOf(ctx, t); err != nil {
			return nil, fmt.Errorf("agent work: %w", err)
		}
	}
	return out, nil
}

func (r *AIAgentWorkRepository) openClientsOf(ctx context.Context, tenant string) ([]mcpoauth.Client, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+mcpClientColumns+` FROM mcp_oauth_clients c
		WHERE c.id IN (SELECT h.client_ref FROM ai_run_handoffs h WHERE h.tenant_id = $1 AND h.open)`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mcpoauth.Client
	for rows.Next() {
		var c mcpoauth.Client
		if err := scanMCPClient(rows, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// EndOfClient implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) EndOfClient(ctx context.Context, tenant, client shared.ID, why aiagentwork.StopReason) (int, error) {
	n, err := endAIAgentWork(ctx, r.db, `h.client_ref = $3 AND h.run_id IN (
		SELECT l.run_id FROM ai_run_handoffs l WHERE l.tenant_id = $1 AND l.client_ref = $3 AND l.open FOR UPDATE SKIP LOCKED)`, tenant, why, client.String())
	if err != nil {
		return 0, fmt.Errorf("end agent work: %w", err)
	}
	return n, nil
}

// endWorkOfBlockedClient ends the work of an application the platform blocks, in
// every organization on purpose. A row somebody holds is left to the sweep.
func endWorkOfBlockedClient(ctx context.Context, tx *sql.Tx, client shared.ID) error {
	_, err := tx.ExecContext(ctx, `
		WITH mine AS (
			SELECT h.run_id FROM ai_run_handoffs h WHERE h.client_ref = $1 AND h.open FOR UPDATE SKIP LOCKED),
		ended AS (
			UPDATE ai_run_handoffs h SET open = false, stop_reason = $2::text, audit_due = true FROM mine
			WHERE h.run_id = mine.run_id RETURNING h.run_id, h.tenant_id)
		UPDATE ai_runs r SET status = 'canceled', error_code = $2::text, completed_at = now(), updated_at = now()
		FROM ended WHERE r.id = ended.run_id AND r.tenant_id = ended.tenant_id`, client.String(), string(aiagentwork.StoppedNotAllowed))
	return err
}

// OpenWork implements aiagentwork.Repository. It reads every organization on
// purpose: the sweep asks for each person what they may do now.
func (r *AIAgentWorkRepository) OpenWork(ctx context.Context) ([]aiagentwork.OpenWork, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT h.tenant_id::text, h.person_id::text, h.client_ref::text, array_agg(h.run_id::text ORDER BY h.run_id), array_agg(h.finding_id::text ORDER BY h.run_id)
		FROM ai_run_handoffs h WHERE h.open AND h.person_id IS NOT NULL AND h.client_ref IS NOT NULL
		GROUP BY h.tenant_id, h.person_id, h.client_ref ORDER BY h.tenant_id, h.person_id, h.client_ref`)
	if err != nil {
		return nil, fmt.Errorf("agent work: %w", err)
	}
	defer rows.Close()
	var out []aiagentwork.OpenWork
	for rows.Next() {
		var (
			tenant, person, client string
			works, findings        []string
		)
		if err := rows.Scan(&tenant, &person, &client, pq.Array(&works), pq.Array(&findings)); err != nil {
			return nil, fmt.Errorf("agent work: %w", err)
		}
		o := aiagentwork.OpenWork{Tenant: shared.MustIDFromString(tenant), Person: shared.MustIDFromString(person), Client: shared.MustIDFromString(client),
			Works: make([]shared.ID, len(works)), Findings: make([]shared.ID, len(works))}
		for i := range works {
			o.Works[i], o.Findings[i] = shared.MustIDFromString(works[i]), shared.MustIDFromString(findings[i])
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// EndWork implements aiagentwork.Repository.
func (r *AIAgentWorkRepository) EndWork(ctx context.Context, tenant, person, client shared.ID, works []shared.ID, why aiagentwork.StopReason) (n int, err error) {
	if len(works) == 0 {
		return 0, nil
	}
	err = r.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIAgentWorkOf(ctx, tx, tenant, person, client); err != nil {
			return err
		}
		n, err = endAIAgentWork(ctx, tx, `h.person_id = $3 AND h.client_ref = $4 AND h.run_id = ANY($5::uuid[])`, tenant, why,
			person.String(), client.String(), checkIDs(works))
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("end agent work: %w", err)
	}
	return n, nil
}

// auditPart is how many ends are recorded in one transaction.
const auditPart = 200

// handOverTime bounds one part of the sweep in the database. It is longer than the
// caller hands work over for, and the last call after that.
const handOverTime = time.Minute

// handOver runs one part of the sweep that hands work to somebody who writes
// about it. One server at a time does that, and it holds no row meanwhile: who
// writes takes a connection of their own, and somebody who has one could be
// waiting for that row. ctx says how long f may hand work over; what f does in
// the database has its own time, so what was written is always marked.
func (r *AIAgentWorkRepository) handOver(ctx context.Context, part string, f func(ctx context.Context, tx *sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	own, cancel := context.WithTimeout(context.WithoutCancel(ctx), handOverTime)
	defer cancel()
	return r.inTx(own, func(tx *sql.Tx) error {
		// The lock of a server that vanished does not outlive this.
		if _, err := tx.ExecContext(own, `SET LOCAL idle_in_transaction_session_timeout = '2min'`); err != nil {
			return err
		}
		var first bool
		if err := tx.QueryRowContext(own, `SELECT pg_try_advisory_xact_lock(hashtextextended('agent-work-sweep:' || $1, 0))`, part).Scan(&first); err != nil || !first {
			return err
		}
		return f(own, tx)
	})
}

// WriteEnded implements aiagentwork.Repository. It reads every organization on
// purpose. An entry is written before its row is marked, so a server that stops
// in between writes it again rather than never.
func (r *AIAgentWorkRepository) WriteEnded(ctx context.Context, write func(aiagentwork.Ended) error) error {
	var after shared.ID
	for {
		last, read, err := r.writeEndedPart(ctx, after, write)
		if err != nil {
			return fmt.Errorf("record ended agent work: %w", err)
		}
		if read < auditPart {
			return nil
		}
		after = last
	}
}

// writeEndedPart hands the ends after one piece of work to write until ctx ends.
// It returns the last piece it read, and how many.
func (r *AIAgentWorkRepository) writeEndedPart(ctx context.Context, after shared.ID, write func(aiagentwork.Ended) error) (last shared.ID, read int, err error) {
	var over error
	err = r.handOver(ctx, "entries", func(own context.Context, tx *sql.Tx) error {
		list, err := endedAIAgentWork(own, tx, after)
		if err != nil || len(list) == 0 {
			return err
		}
		last, read = list[len(list)-1].Work, len(list)
		done := make([]string, 0, len(list))
		for _, e := range list {
			if over = ctx.Err(); over != nil {
				break
			}
			if write(e) == nil {
				done = append(done, e.Work.String())
			}
		}
		// Each row was read here, whatever organization it is of.
		_, err = tx.ExecContext(own, `UPDATE ai_run_handoffs SET audit_due = false WHERE run_id = ANY($1::uuid[]) AND audit_due`, pq.Array(done))
		return err
	})
	return last, read, errors.Join(err, over)
}

// endedAIAgentWork reads ends without an entry. A person's stop is written by
// their own request, which has a minute for it.
func endedAIAgentWork(ctx context.Context, tx *sql.Tx, after shared.ID) ([]aiagentwork.Ended, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT h.tenant_id::text, h.run_id::text, h.finding_id::text, h.kind, h.ai_agent_name, COALESCE(h.stop_reason, ''), COALESCE(h.replaced_by::text, ''),
		       COALESCE(h.stopped_by::text, ''), COALESCE(r.completed_at, now())
		FROM ai_run_handoffs h JOIN ai_runs r ON r.id = h.run_id AND r.tenant_id = h.tenant_id
		WHERE h.audit_due AND h.run_id > $1 AND (h.stop_reason IS DISTINCT FROM 'by_person' OR r.completed_at < now() - interval '1 minute')
		ORDER BY h.run_id LIMIT $2`, after.String(), auditPart)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []aiagentwork.Ended
	for rows.Next() {
		var (
			e                                     aiagentwork.Ended
			tenant, work, finding, replacedBy, by string
		)
		if err := rows.Scan(&tenant, &work, &finding, &e.Kind, &e.AIAgentName, &e.Reason, &replacedBy, &by, &e.At); err != nil {
			return nil, err
		}
		e.Tenant, e.Work, e.Finding = shared.MustIDFromString(tenant), shared.MustIDFromString(work), shared.MustIDFromString(finding)
		if replacedBy != "" {
			e.ReplacedBy = shared.MustIDFromString(replacedBy)
		}
		if by != "" {
			e.StoppedBy = shared.MustIDFromString(by)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// overduePart bounds one statement of the sweep.
const overduePart = 500

// EndOverdue implements aiagentwork.Repository. It reads every organization on
// purpose. Each condition is of the row itself; none needs another to hold. The
// last sign of life is asked again on the row once it is held: an agent may have
// shown up since the statement began.
func (r *AIAgentWorkRepository) EndOverdue(ctx context.Context) (int, error) {
	total := 0
	for {
		res, err := r.db.ExecContext(ctx, `
			WITH open AS (
				SELECT h.run_id, h.tenant_id, h.person_id, h.client_ref, h.finding_id, h.last_seen_at FROM ai_run_handoffs h WHERE h.open),
			due AS (
				SELECT o.run_id, CASE
					WHEN NOT EXISTS (SELECT 1 FROM tenant_members m JOIN users u ON u.id = m.user_id
						WHERE m.tenant_id = o.tenant_id AND m.user_id = o.person_id AND m.status = 'active' AND u.status = 'active'
						  AND (m.expires_at IS NULL OR m.expires_at > now())) THEN 'person_left'
					WHEN o.client_ref IS NULL THEN 'disconnected'
					WHEN f.id IS NULL THEN 'finding_deleted'
					WHEN f.pentest_campaign_id IS NOT NULL OR f.source = ANY($4) THEN 'not_allowed'
					WHEN f.asset_out_of_scope THEN 'out_of_scope'
					WHEN f.status = ANY($1) THEN 'finding_closed'
					WHEN r.status = 'queued' AND GREATEST(r.created_at, o.last_seen_at) < now() - make_interval(secs => $2) THEN 'no_answer'
				END AS why
				FROM open o JOIN ai_runs r ON r.id = o.run_id AND r.tenant_id = o.tenant_id
				LEFT JOIN findings f ON f.tenant_id = o.tenant_id AND f.id = o.finding_id),
			free AS (
				SELECT h.run_id, due.why FROM ai_run_handoffs h JOIN due ON due.run_id = h.run_id
				WHERE h.open AND due.why IS NOT NULL
				  AND (due.why <> 'no_answer' OR h.last_seen_at IS NULL OR h.last_seen_at < now() - make_interval(secs => $2)) LIMIT $3 FOR UPDATE OF h SKIP LOCKED),
			ended AS (
				UPDATE ai_run_handoffs h SET open = false, stop_reason = free.why, audit_due = true FROM free WHERE h.run_id = free.run_id RETURNING h.run_id, h.tenant_id, free.why)
			UPDATE ai_runs r SET status = CASE ended.why WHEN 'no_answer' THEN 'failed' ELSE 'canceled' END, error_code = ended.why,
				completed_at = now(), updated_at = now()
			FROM ended WHERE r.id = ended.run_id AND r.tenant_id = ended.tenant_id`,
			closedForAICheck(), aiagentwork.MaxAge.Seconds(), overduePart, peopleSources())
		if err != nil {
			return total, fmt.Errorf("sweep agent work: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += int(n)
		if n < overduePart {
			return total, nil
		}
	}
}

func peopleSources() any {
	sources := aiagentwork.PeopleSources()
	out := make([]string, len(sources))
	for i, s := range sources {
		out[i] = string(s)
	}
	return pq.Array(out)
}

// TellGivers implements aiagentwork.Repository. It reads every organization on
// purpose. A notice that cannot be sent is tried for a day.
func (r *AIAgentWorkRepository) TellGivers(ctx context.Context, tell func(aiagentwork.Told) error) error {
	var over error
	err := r.handOver(ctx, "notices", func(own context.Context, tx *sql.Tx) error {
		list, works, err := toldAIAgentWork(own, tx)
		if err != nil {
			return err
		}
		var done []string
		for i, t := range list {
			if over = ctx.Err(); over != nil {
				break
			}
			if tell(t) == nil {
				done = append(done, works[i]...)
			}
		}
		_, err = tx.ExecContext(own, `
			UPDATE ai_run_handoffs h SET tell_giver = false FROM ai_runs r
			WHERE h.tell_giver AND r.id = h.run_id AND r.tenant_id = h.tenant_id
			  AND (h.run_id = ANY($1::uuid[]) OR h.person_id IS NULL OR r.completed_at < now() - interval '1 day')`, pq.Array(done))
		return err
	})
	if err = errors.Join(err, over); err != nil {
		return fmt.Errorf("tell the givers of agent work: %w", err)
	}
	return nil
}

// toldAIAgentWork reads the givers to tell, with the work each notice is about.
func toldAIAgentWork(ctx context.Context, tx *sql.Tx) (list []aiagentwork.Told, works [][]string, err error) {
	rows, err := tx.QueryContext(ctx, `
		WITH due AS (
			SELECT h.run_id, h.tenant_id, h.person_id, h.ai_agent_name, h.finding_id FROM ai_run_handoffs h
			WHERE h.tell_giver AND h.person_id IS NOT NULL)
		SELECT tenant_id::text, person_id::text, ai_agent_name, count(*), min(finding_id::text), array_agg(run_id::text) FROM due
		GROUP BY tenant_id, person_id, ai_agent_name`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			t                       aiagentwork.Told
			tenant, person, finding string
			ids                     []string
		)
		if err := rows.Scan(&tenant, &person, &t.AIAgentName, &t.Findings, &finding, pq.Array(&ids)); err != nil {
			return nil, nil, err
		}
		t.Tenant, t.Person, t.Finding = shared.MustIDFromString(tenant), shared.MustIDFromString(person), shared.MustIDFromString(finding)
		list, works = append(list, t), append(works, ids)
	}
	return list, works, rows.Err()
}

// openAIAgentChecks are the findings an outside agent checks right now. The caller
// holds lockAIQueueOf and is about to start the built-in check.
func openAIAgentChecks(ctx context.Context, tx *sql.Tx, tenant shared.ID, findings []string) (map[string]bool, error) {
	return makeRoomForAIRun(ctx, tx, tenant, aiagentwork.KindCheck.UseCase(), findings, "")
}

// makeRoomForAIRun are the findings an outside agent works on right now, an
// independent look aside. The caller holds lockAIQueueOf. Work of a silent agent
// makes room for the one who asks, as it does for another agent; by is the run
// that takes over, when it has an id already.
func makeRoomForAIRun(ctx context.Context, tx *sql.Tx, tenant shared.ID, useCase string, findings []string, by string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT r.id::text, r.subject_id::text, COALESCE(`+silentAIAgentWork+`, false) FROM ai_runs r`+aiAgentWorkOf+`
		WHERE r.tenant_id = $1 AND r.subject_type = 'finding' AND r.subject_id = ANY($2::uuid[]) AND r.use_case = $3
		  AND r.executor = 'external' AND NOT r.independent AND `+inFlightAIRun, tenant.String(), pq.Array(findings), useCase)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, silent := map[string]bool{}, map[string]string{}
	for rows.Next() {
		var (
			run, finding string
			gone         bool
		)
		if err := rows.Scan(&run, &finding, &gone); err != nil {
			return nil, err
		}
		out[finding] = true
		if gone {
			silent[run] = finding
		}
	}
	if err := rows.Err(); err != nil || len(silent) == 0 {
		return out, err
	}
	old := make([]string, 0, len(silent))
	for run := range silent {
		old = append(old, run)
	}
	slices.Sort(old)
	var next []string
	if by != "" {
		next = slices.Repeat([]string{by}, len(old))
	}
	freed, err := replaceSilentWork(ctx, tx, tenant, old, next)
	for run := range freed {
		delete(out, silent[run])
	}
	return out, err
}
