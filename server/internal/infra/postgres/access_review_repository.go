package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/accessreview"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type accessReviewQuerier interface {
	accessQuerier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// AccessReviewRepository stores access reviews and reads the access they are
// about. Every query is scoped to one organization.
type AccessReviewRepository struct {
	db *DB
	q  accessReviewQuerier
}

// NewAccessReviewRepository returns the repository.
func NewAccessReviewRepository(db *DB) *AccessReviewRepository {
	return &AccessReviewRepository{db: db, q: db}
}

var _ accessreview.Repository = (*AccessReviewRepository)(nil)

// InTx runs fn in one transaction.
func (r *AccessReviewRepository) InTx(ctx context.Context, fn func(accessreview.Repository) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin access review: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(&AccessReviewRepository{db: r.db, q: tx}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit access review: %w", err)
	}
	return nil
}

// Sees counts what each account reaches (see accessSees).
func (r *AccessReviewRepository) Sees(ctx context.Context, tenantID shared.ID, userIDs []shared.ID, viewer *shared.ID) (map[shared.ID]accessreview.Sees, error) {
	return accessSees(ctx, r.q, tenantID, userIDs, viewer)
}

const accessReviewColumns = `id, tenant_id, status, started_by, started_at, finished_by, finished_at, result_hash`

func scanAccessReview(row *sql.Row) (*accessreview.Review, error) {
	var (
		rev                 accessreview.Review
		id, tenant          string
		startedBy, finisher sql.NullString
		finishedAt          sql.NullTime
		hash                sql.NullString
	)
	err := row.Scan(&id, &tenant, &rev.Status, &startedBy, &rev.StartedAt, &finisher, &finishedAt, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read access review: %w", err)
	}
	rev.ID, rev.TenantID = shared.MustIDFromString(id), shared.MustIDFromString(tenant)
	rev.StartedBy, rev.FinishedBy = parseNullID(startedBy), parseNullID(finisher)
	if finishedAt.Valid {
		rev.FinishedAt = &finishedAt.Time
	}
	rev.ResultHash = hash.String
	return &rev, nil
}

// Open returns the open review, or nil.
func (r *AccessReviewRepository) Open(ctx context.Context, tenantID shared.ID, lock bool) (*accessreview.Review, error) {
	q := `SELECT ` + accessReviewColumns + ` FROM access_reviews WHERE tenant_id = $1 AND status = 'open'`
	if lock {
		q += forUpdate
	}
	return scanAccessReview(r.q.QueryRowContext(ctx, q, tenantID.String()))
}

// LastFinished returns the latest finished review, or nil.
func (r *AccessReviewRepository) LastFinished(ctx context.Context, tenantID shared.ID) (*accessreview.Review, error) {
	return scanAccessReview(r.q.QueryRowContext(ctx, `SELECT `+accessReviewColumns+` FROM access_reviews
		WHERE tenant_id = $1 AND status = 'finished' ORDER BY finished_at DESC, id DESC LIMIT 1`, tenantID.String()))
}

// Get returns one review of the organization.
func (r *AccessReviewRepository) Get(ctx context.Context, tenantID, reviewID shared.ID) (*accessreview.Review, error) {
	rev, err := scanAccessReview(r.q.QueryRowContext(ctx, `SELECT `+accessReviewColumns+` FROM access_reviews
		WHERE tenant_id = $1 AND id = $2`, tenantID.String(), reviewID.String()))
	if err == nil && rev == nil {
		return nil, accessreview.ErrNotFound
	}
	return rev, err
}

// Create opens a review.
func (r *AccessReviewRepository) Create(ctx context.Context, rev *accessreview.Review) error {
	_, err := r.q.ExecContext(ctx, `INSERT INTO access_reviews (id, tenant_id, status, started_by, started_at)
		VALUES ($1, $2, $3, $4, $5)`,
		rev.ID.String(), rev.TenantID.String(), string(rev.Status), nullID(rev.StartedBy), rev.StartedAt)
	if isUniqueViolation(err) {
		return accessreview.ErrAlreadyOpen
	}
	if err != nil {
		return fmt.Errorf("create access review: %w", err)
	}
	return nil
}

// Finish freezes an open review.
func (r *AccessReviewRepository) Finish(ctx context.Context, rev *accessreview.Review) error {
	res, err := r.q.ExecContext(ctx, `UPDATE access_reviews
		SET status = 'finished', finished_by = $3, finished_at = $4, result_hash = $5
		WHERE tenant_id = $1 AND id = $2 AND status = 'open'`,
		rev.TenantID.String(), rev.ID.String(), nullID(rev.FinishedBy), rev.FinishedAt, rev.ResultHash)
	if err != nil {
		return fmt.Errorf("finish access review: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return accessreview.ErrNoneOpen
	}
	return nil
}

// reviewItemRow is one row as written: the same shape for insert and update.
type reviewItemRow struct {
	SubjectID string          `json:"subject_id"`
	Kind      string          `json:"kind"`
	UserID    *string         `json:"user_id"`
	MemberID  *string         `json:"member_id"`
	APIKeyID  *string         `json:"api_key_id"`
	Name      string          `json:"name"`
	Email     string          `json:"email"`
	ToCheck   bool            `json:"to_check"`
	Flags     []string        `json:"flags"`
	Version   string          `json:"version"`
	Snapshot  json.RawMessage `json:"snapshot"`
}

func reviewOptionalID(id *shared.ID) *string {
	if id == nil {
		return nil
	}
	s := id.String()
	return &s
}

// AddItems inserts rows into an open review. A subject that already has one is
// left alone. The review row is share locked in the same statement, so a
// finish that is under way is waited for and a finished result gets no row.
func (r *AccessReviewRepository) AddItems(ctx context.Context, tenantID shared.ID, items []accessreview.Item) error {
	if len(items) == 0 {
		return nil
	}
	rows := make([]reviewItemRow, len(items))
	for i := range items {
		it := &items[i]
		snap, err := json.Marshal(it.Snapshot)
		if err != nil {
			return fmt.Errorf("encode snapshot: %w", err)
		}
		memberID := it.MemberID.String()
		row := reviewItemRow{
			SubjectID: it.SubjectID.String(), Kind: string(it.Kind), UserID: reviewOptionalID(it.UserID),
			APIKeyID: reviewOptionalID(it.APIKeyID), Name: it.Name, Email: it.Email, ToCheck: it.ToCheck,
			Flags: flagStrings(it.Flags), Version: it.Version, Snapshot: snap,
		}
		if it.Kind != accessreview.KindKey {
			row.MemberID = &memberID
		}
		rows[i] = row
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("encode access review rows: %w", err)
	}
	_, err = r.q.ExecContext(ctx, `
		WITH open_review AS (
		       SELECT id FROM access_reviews
		       WHERE tenant_id = $1 AND id = $2 AND status = 'open'
		       FOR SHARE)
		INSERT INTO access_review_items (tenant_id, review_id, subject_id, kind, user_id, member_id, api_key_id,
		                                 name, email, to_check, flags, version, snapshot)
		SELECT $1, o.id, x.subject_id, x.kind, x.user_id, x.member_id, x.api_key_id, x.name, x.email, x.to_check,
		       ARRAY(SELECT jsonb_array_elements_text(x.flags)), x.version, x.snapshot
		FROM open_review o, jsonb_to_recordset($3::jsonb) AS x(subject_id uuid, kind text, user_id uuid, member_id uuid,
		     api_key_id uuid, name text, email text, to_check boolean, flags jsonb, version text, snapshot jsonb)
		ON CONFLICT (review_id, subject_id) DO NOTHING`,
		tenantID.String(), items[0].ReviewID.String(), string(b))
	if err != nil {
		return fmt.Errorf("add access review rows: %w", err)
	}
	return nil
}

// forgetAccessReviewCopies replaces the name and clears the address that
// access reviews of every organization copied from an erased account.
func forgetAccessReviewCopies(ctx context.Context, tx *sql.Tx, userID shared.ID, label string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE access_review_items SET name = $2, email = ''
		WHERE user_id = $1`, userID.String(), label); err != nil {
		return fmt.Errorf("anonymise access reviews: %w", err)
	}
	return nil
}

func flagStrings(flags []accessreview.Flag) []string {
	out := make([]string, len(flags))
	for i, f := range flags {
		out[i] = string(f)
	}
	return out
}

// SaveItem writes a row's state and decision.
func (r *AccessReviewRepository) SaveItem(ctx context.Context, tenantID shared.ID, it accessreview.Item) error {
	snap, err := json.Marshal(it.Snapshot)
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	var sees []byte
	if it.Sees != nil {
		if sees, err = json.Marshal(it.Sees); err != nil {
			return fmt.Errorf("encode sees: %w", err)
		}
	}
	can := it.Can
	if can == nil {
		can = []string{}
	}
	_, err = r.q.ExecContext(ctx, `
		UPDATE access_review_items
		SET to_check = $4, flags = $5, version = $6, snapshot = $7, can = $8, sees = $9,
		    decision = $10, decided_by = $11, decided_at = $12
		WHERE tenant_id = $1 AND review_id = $2 AND subject_id = $3`,
		tenantID.String(), it.ReviewID.String(), it.SubjectID.String(), it.ToCheck, pq.Array(flagStrings(it.Flags)),
		it.Version, string(snap), string(mustJSON(can)), reviewJSON(sees), string(it.Decision),
		nullID(it.DecidedBy), it.DecidedAt)
	if err != nil {
		return fmt.Errorf("save access review row: %w", err)
	}
	return nil
}

func mustJSON(v []string) []byte {
	b, _ := json.Marshal(v)
	return b
}

func reviewJSON(b []byte) sql.NullString {
	return sql.NullString{String: string(b), Valid: b != nil}
}

// Items lists rows of a review, ordered by subject.
func (r *AccessReviewRepository) Items(ctx context.Context, tenantID, reviewID shared.ID, q accessreview.ItemQuery) ([]accessreview.Item, error) {
	var (
		toCheck  sql.NullBool
		after    sql.NullString
		limit    sql.NullInt64
		members  any
		subjects any
	)
	if q.ToCheck != nil {
		toCheck = sql.NullBool{Bool: *q.ToCheck, Valid: true}
	}
	if !q.After.IsZero() {
		after = nullIDValue(q.After)
	}
	if q.Limit > 0 {
		limit = sql.NullInt64{Int64: int64(q.Limit), Valid: true}
	}
	if q.MemberIDs != nil {
		members = pq.Array(reviewIDs(q.MemberIDs))
	}
	if q.SubjectIDs != nil {
		subjects = pq.Array(reviewIDs(q.SubjectIDs))
	}
	rows, err := r.q.QueryContext(ctx, `
		SELECT i.review_id, i.subject_id, coalesce(i.member_id, i.api_key_id), i.kind, i.user_id, i.api_key_id,
		       i.name, i.email, i.to_check, i.flags, i.version, i.snapshot, i.can, i.sees,
		       i.decision, i.decided_by, coalesce(d.name, ''), i.decided_at
		FROM access_review_items i
		LEFT JOIN users d ON d.id = i.decided_by
		WHERE i.tenant_id = $1 AND i.review_id = $2
		  AND ($3::boolean IS NULL OR i.to_check = $3)
		  AND ($4::uuid IS NULL OR i.subject_id > $4)
		  AND ($6::uuid[] IS NULL OR coalesce(i.member_id, i.api_key_id) = ANY($6))
		  AND ($7::uuid[] IS NULL OR i.subject_id = ANY($7))
		ORDER BY i.subject_id
		LIMIT $5`, tenantID.String(), reviewID.String(), toCheck, after, limit, members, subjects)
	if err != nil {
		return nil, fmt.Errorf("list access review rows: %w", err)
	}
	out := []accessreview.Item{}
	err = collectRows(rows, func() error {
		var (
			it                           accessreview.Item
			review, subject              string
			member, user, key, decidedBy sql.NullString
			flags                        []string
			snapshot, can, sees          []byte
			decidedAt                    sql.NullTime
		)
		if err := rows.Scan(&review, &subject, &member, &it.Kind, &user, &key, &it.Name, &it.Email, &it.ToCheck,
			pq.Array(&flags), &it.Version, &snapshot, &can, &sees, &it.Decision, &decidedBy, &it.DecidedByName,
			&decidedAt); err != nil {
			return err
		}
		it.ReviewID, it.SubjectID = shared.MustIDFromString(review), shared.MustIDFromString(subject)
		if m := parseNullID(member); m != nil {
			it.MemberID = *m
		}
		it.UserID, it.APIKeyID, it.DecidedBy = parseNullID(user), parseNullID(key), parseNullID(decidedBy)
		for _, f := range flags {
			it.Flags = append(it.Flags, accessreview.Flag(f))
		}
		if err := json.Unmarshal(snapshot, &it.Snapshot); err != nil {
			return err
		}
		if can != nil {
			if err := json.Unmarshal(can, &it.Can); err != nil {
				return err
			}
		}
		if sees != nil {
			it.Sees = &accessreview.Sees{}
			if err := json.Unmarshal(sees, it.Sees); err != nil {
				return err
			}
		}
		if decidedAt.Valid {
			it.DecidedAt = &decidedAt.Time
		}
		out = append(out, it)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list access review rows: %w", err)
	}
	return out, nil
}

// Counts counts the rows of a review by group.
func (r *AccessReviewRepository) Counts(ctx context.Context, tenantID, reviewID shared.ID) (accessreview.Counts, error) {
	var c accessreview.Counts
	err := r.q.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE to_check), count(*) FILTER (WHERE NOT to_check),
		       count(*) FILTER (WHERE to_check AND decision = 'pending'),
		       count(*) FILTER (WHERE NOT to_check AND decision = 'pending')
		FROM access_review_items WHERE tenant_id = $1 AND review_id = $2`,
		tenantID.String(), reviewID.String()).Scan(&c.ToCheck, &c.Unchanged, &c.ToCheckPending, &c.UnchangedPending)
	if err != nil {
		return c, fmt.Errorf("count access review rows: %w", err)
	}
	return c, nil
}

// Subjects reads who has access now: every membership that was not offboarded
// (people and machine accounts) and every active API key with no account.
func (r *AccessReviewRepository) Subjects(ctx context.Context, tenantID shared.ID, q accessreview.SubjectQuery) ([]accessreview.Subject, error) {
	var ids any
	if q.IDs != nil {
		if len(q.IDs) == 0 {
			return nil, nil
		}
		ids = pq.Array(reviewIDs(q.IDs))
	}
	var notIn sql.NullString
	if q.NotIn != nil {
		notIn = nullIDValue(*q.NotIn)
	}
	tid := tenantID.String()

	out := []accessreview.Subject{}
	byUser := map[string]int{}
	rows, err := r.q.QueryContext(ctx, `
		SELECT tm.id, tm.user_id, u.name, u.email, u.kind = 'service', ver.role, tm.status, tm.kind = 'external',
		       u.last_login_at, coalesce(tm.joined_at, u.created_at)
		FROM tenant_members tm
		JOIN users u ON u.id = tm.user_id
		JOIN v_user_effective_role ver ON ver.tenant_id = tm.tenant_id AND ver.user_id = tm.user_id
		WHERE tm.tenant_id = $1 AND tm.status <> 'offboarded'
		  AND ($2::uuid[] IS NULL OR tm.user_id = ANY($2))
		  AND ($3::uuid IS NULL OR NOT EXISTS (SELECT 1 FROM access_review_items i
		       WHERE i.tenant_id = $1 AND i.review_id = $3 AND i.subject_id = tm.user_id))
		ORDER BY tm.user_id`, tid, ids, notIn)
	if err != nil {
		return nil, fmt.Errorf("members to review: %w", err)
	}
	var users []string
	err = collectRows(rows, func() error {
		var (
			s            accessreview.Subject
			member, user string
			machine      bool
			lastSeen     sql.NullTime
		)
		if err := rows.Scan(&member, &user, &s.Name, &s.Email, &machine, &s.Access.Role, &s.Access.Status,
			&s.Access.Outside, &lastSeen, &s.Access.Since); err != nil {
			return err
		}
		uid := shared.MustIDFromString(user)
		s.SubjectID, s.MemberID, s.UserID = uid, shared.MustIDFromString(member), &uid
		s.Access.Kind, s.Access.AI = accessreview.KindPerson, accessreview.AINone
		if machine {
			s.Access.Kind, s.Email = accessreview.KindMachine, ""
		}
		if lastSeen.Valid && !machine {
			s.Access.LastSeen = &lastSeen.Time
		}
		byUser[user] = len(out)
		users = append(users, user)
		out = append(out, s)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("members to review: %w", err)
	}
	if len(users) > 0 {
		if err := r.accountAccess(ctx, tid, users, out, byUser); err != nil {
			return nil, err
		}
	}
	keys, err := r.orphanKeys(ctx, tid, ids, notIn)
	if err != nil {
		return nil, err
	}
	return append(out, keys...), nil
}

// accountAccess fills the roles, teams, grants, keys and apps of the accounts.
func (r *AccessReviewRepository) accountAccess(ctx context.Context, tid string, users []string, out []accessreview.Subject, byUser map[string]int) error {
	arr := pq.Array(users)
	at := func(user string) *accessreview.Snapshot { return &out[byUser[user]].Access }
	read := func(what, query string, scan func(*sql.Rows) error) error {
		rows, err := r.q.QueryContext(ctx, query, tid, arr)
		if err != nil {
			return fmt.Errorf("%s to review: %w", what, err)
		}
		if err := collectRows(rows, func() error { return scan(rows) }); err != nil {
			return fmt.Errorf("%s to review: %w", what, err)
		}
		return nil
	}

	err := read("roles", `
		SELECT ur.user_id, ro.id, ro.name, ur.group_id, ro.tenant_id IS NOT NULL, ro.has_full_data_access,
		       coalesce(ro.ai_level, ''),
		       ARRAY(SELECT p.id FROM role_permissions rp
		             JOIN permissions p ON p.id = rp.permission_id AND p.is_active
		             WHERE rp.role_id = ro.id ORDER BY p.id)
		FROM v_user_role_grants ur
		JOIN roles ro ON ro.id = ur.role_id AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id)
		WHERE ur.tenant_id = $1 AND ur.user_id = ANY($2::uuid[])
		ORDER BY ur.user_id, ro.id, ur.group_id`, func(rows *sql.Rows) error {
		var (
			user, ai string
			ref      accessreview.RoleRef
			team     sql.NullString
			fullData bool
			perms    []string
		)
		if err := rows.Scan(&user, &ref.ID, &ref.Name, &team, &ref.Custom, &fullData, &ai, pq.Array(&perms)); err != nil {
			return err
		}
		s := at(user)
		ref.TeamID = team.String
		ref.Privileged = permission.IsPrivilegedRole(perms, fullData)
		ref.Administrator = ref.ID == role.OwnerRoleID.String() || ref.ID == role.AdminRoleID.String()
		s.Roles = append(s.Roles, ref)
		s.FullData = s.FullData || fullData
		if ai == accessreview.AIWork || (ai == accessreview.AIUse && s.AI == accessreview.AINone) {
			s.AI = ai
		}
		s.Permissions = append(s.Permissions, perms...)
		return nil
	})
	if err != nil {
		return err
	}
	for _, i := range byUser {
		out[i].Access.Permissions = sortedUnique(out[i].Access.Permissions)
	}

	err = read("teams", `
		SELECT gm.user_id, g.id, g.name FROM group_members gm
		JOIN groups g ON g.id = gm.group_id AND g.tenant_id = $1 AND g.is_active
		WHERE gm.user_id = ANY($2::uuid[]) AND (gm.expires_at IS NULL OR gm.expires_at > now())
		ORDER BY gm.user_id, g.id`, func(rows *sql.Rows) error {
		var user string
		var t accessreview.TeamRef
		if err := rows.Scan(&user, &t.ID, &t.Name); err != nil {
			return err
		}
		at(user).Teams = append(at(user).Teams, t)
		return nil
	})
	if err != nil {
		return err
	}

	err = read("direct grants", `
		SELECT user_id, count(*), max(granted_at) FROM asset_access_grants
		WHERE tenant_id = $1 AND user_id = ANY($2::uuid[]) GROUP BY user_id`, func(rows *sql.Rows) error {
		var user string
		var n int
		var newest sql.NullTime
		if err := rows.Scan(&user, &n, &newest); err != nil {
			return err
		}
		at(user).Grants = n
		if newest.Valid {
			at(user).LastGrant = &newest.Time
		}
		return nil
	})
	if err != nil {
		return err
	}

	err = read("API keys", `
		SELECT user_id, count(*) FILTER (WHERE status = 'active' AND (expires_at IS NULL OR expires_at > now())),
		       max(last_used_at)
		FROM api_keys WHERE tenant_id = $1 AND user_id = ANY($2::uuid[]) GROUP BY user_id`, func(rows *sql.Rows) error {
		var user string
		var n int
		var used sql.NullTime
		if err := rows.Scan(&user, &n, &used); err != nil {
			return err
		}
		s := at(user)
		s.Keys = n
		// A machine account never signs in: it was last seen with its key.
		if s.Kind == accessreview.KindMachine && used.Valid {
			s.LastSeen = &used.Time
		}
		return nil
	})
	if err != nil {
		return err
	}

	return read("apps", `
		SELECT user_id, count(*) FROM mcp_oauth_grants
		WHERE tenant_id = $1 AND user_id = ANY($2::uuid[]) AND revoked_at IS NULL AND expires_at > now()
		GROUP BY user_id`, func(rows *sql.Rows) error {
		var user string
		var n int
		if err := rows.Scan(&user, &n); err != nil {
			return err
		}
		at(user).Apps = n
		return nil
	})
}

func (r *AccessReviewRepository) orphanKeys(ctx context.Context, tid string, ids any, notIn sql.NullString) ([]accessreview.Subject, error) {
	rows, err := r.q.QueryContext(ctx, `
		SELECT k.id, k.name, k.scopes, k.last_used_at, k.created_at
		FROM api_keys k
		WHERE k.tenant_id = $1 AND k.user_id IS NULL AND k.status = 'active'
		  AND (k.expires_at IS NULL OR k.expires_at > now())
		  AND ($2::uuid[] IS NULL OR k.id = ANY($2))
		  AND ($3::uuid IS NULL OR NOT EXISTS (SELECT 1 FROM access_review_items i
		       WHERE i.tenant_id = $1 AND i.review_id = $3 AND i.subject_id = k.id))
		ORDER BY k.id`, tid, ids, notIn)
	if err != nil {
		return nil, fmt.Errorf("keys to review: %w", err)
	}
	var out []accessreview.Subject
	err = collectRows(rows, func() error {
		var (
			id     string
			scopes []string
			used   sql.NullTime
			s      accessreview.Subject
		)
		if err := rows.Scan(&id, &s.Name, pq.Array(&scopes), &used, &s.Access.Since); err != nil {
			return err
		}
		key := shared.MustIDFromString(id)
		s.SubjectID, s.MemberID, s.APIKeyID = key, key, &key
		s.Access.Kind, s.Access.Permissions, s.Access.AI = accessreview.KindKey, sortedUnique(scopes), accessreview.AINone
		if used.Valid {
			s.Access.LastSeen = &used.Time
		}
		out = append(out, s)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("keys to review: %w", err)
	}
	return out, nil
}

func sortedUnique(v []string) []string {
	slices.Sort(v)
	return slices.Compact(v)
}
