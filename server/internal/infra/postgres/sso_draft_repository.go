package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// SSODraftRepository implements ssodraft.Repository.
type SSODraftRepository struct{ db *DB }

// NewSSODraftRepository creates the repository.
func NewSSODraftRepository(db *DB) *SSODraftRepository { return &SSODraftRepository{db: db} }

var _ ssodraft.Repository = (*SSODraftRepository)(nil)

const ssoDraftColumns = `id, tenant_id, provider, client_id, client_secret_encrypted, directory_id,
	client_secret_expires_on, revision, prepared_by, prepared_at, tested_by, tested_account,
	tested_workspace_domain, tested_at, sent_back_by, sent_back_at, notified_revision, created_at, updated_at`

// ssoDraftDropTest voids the passed test of a row.
const ssoDraftDropTest = `tested_revision = NULL, tested_by = NULL, tested_account = NULL,
	tested_workspace_domain = NULL, tested_at = NULL`

// Create stores a new draft at revision 1.
func (r *SSODraftRepository) Create(ctx context.Context, d *ssodraft.Draft) error {
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO tenant_sso_drafts (id, tenant_id, provider, client_id, client_secret_encrypted,
			directory_id, client_secret_expires_on, prepared_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING revision, prepared_at, created_at, updated_at`,
		d.ID.String(), d.TenantID.String(), string(d.Provider), d.ClientID, d.SecretEncrypted,
		nullString(d.DirectoryID), nullTime(d.SecretExpiresOn), nullIDValue(d.PreparedBy),
	).Scan(&d.Revision, &d.PreparedAt, &d.CreatedAt, &d.UpdatedAt)
	if isUniqueViolation(err) {
		return ssodraft.ErrExists
	}
	if err != nil {
		return fmt.Errorf("create sign-in draft: %w", err)
	}
	return nil
}

// Get returns the organization's draft.
func (r *SSODraftRepository) Get(ctx context.Context, tenantID, id shared.ID) (*ssodraft.Draft, error) {
	return scanSSODraft(r.db.QueryRowContext(ctx,
		`SELECT `+ssoDraftColumns+` FROM tenant_sso_drafts WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String()))
}

// GetByProvider returns the organization's draft for a provider.
func (r *SSODraftRepository) GetByProvider(ctx context.Context, tenantID shared.ID, provider identityprovider.Provider) (*ssodraft.Draft, error) {
	return scanSSODraft(r.db.QueryRowContext(ctx,
		`SELECT `+ssoDraftColumns+` FROM tenant_sso_drafts WHERE tenant_id = $1 AND provider = $2`,
		tenantID.String(), string(provider)))
}

// List returns the organization's drafts.
func (r *SSODraftRepository) List(ctx context.Context, tenantID shared.ID) ([]*ssodraft.Draft, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+ssoDraftColumns+` FROM tenant_sso_drafts WHERE tenant_id = $1 ORDER BY provider`,
		tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list sign-in drafts: %w", err)
	}
	return scanSSODrafts(rows)
}

// Save writes an edit of the draft read at d.Revision.
func (r *SSODraftRepository) Save(ctx context.Context, d *ssodraft.Draft) error {
	err := r.db.QueryRowContext(ctx, `
		UPDATE tenant_sso_drafts
		   SET client_id = $4, client_secret_encrypted = $5, directory_id = $6, client_secret_expires_on = $7,
		       prepared_by = $8, prepared_at = NOW(), revision = revision + 1, `+ssoDraftDropTest+`,
		       sent_back_by = NULL, sent_back_at = NULL, updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2 AND revision = $3
		RETURNING revision, prepared_at, updated_at`,
		d.TenantID.String(), d.ID.String(), d.Revision, d.ClientID, d.SecretEncrypted,
		nullString(d.DirectoryID), nullTime(d.SecretExpiresOn), nullIDValue(d.PreparedBy),
	).Scan(&d.Revision, &d.PreparedAt, &d.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r.missed(ctx, d.TenantID, d.ID)
	}
	if err != nil {
		return fmt.Errorf("save sign-in draft: %w", err)
	}
	d.Test, d.SentBackBy, d.SentBackAt = nil, shared.ID{}, nil
	return nil
}

// Delete removes the draft at revision.
func (r *SSODraftRepository) Delete(ctx context.Context, tenantID, id shared.ID, revision int) error {
	ok, err := r.touched(ctx, "discard sign-in draft",
		`DELETE FROM tenant_sso_drafts WHERE tenant_id = $1 AND id = $2 AND revision = $3`,
		tenantID.String(), id.String(), revision)
	if err != nil || ok {
		return err
	}
	return r.missed(ctx, tenantID, id)
}

// RecordPass stores a passed test of revision.
func (r *SSODraftRepository) RecordPass(ctx context.Context, tenantID, id shared.ID, revision int, t ssodraft.Test) (bool, error) {
	return r.touched(ctx, "record sign-in draft test", `
		UPDATE tenant_sso_drafts
		   SET tested_revision = $3, tested_by = $4, tested_account = $5, tested_workspace_domain = $6,
		       tested_at = $7, updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2 AND revision = $3`,
		tenantID.String(), id.String(), revision, nullIDValue(t.By), t.Account,
		nullString(t.WorkspaceDomain), t.At)
}

// ClearPass drops the passed test of revision.
func (r *SSODraftRepository) ClearPass(ctx context.Context, tenantID, id shared.ID, revision int) error {
	_, err := r.touched(ctx, "clear sign-in draft test", `
		UPDATE tenant_sso_drafts SET `+ssoDraftDropTest+`, updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2 AND revision = $3`,
		tenantID.String(), id.String(), revision)
	return err
}

// SendBack moves the draft on and notes who returned it.
func (r *SSODraftRepository) SendBack(ctx context.Context, tenantID, id shared.ID, revision int, by shared.ID) error {
	ok, err := r.touched(ctx, "send back sign-in draft", `
		UPDATE tenant_sso_drafts
		   SET revision = revision + 1, `+ssoDraftDropTest+`, sent_back_by = $4, sent_back_at = NOW(),
		       updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2 AND revision = $3`,
		tenantID.String(), id.String(), revision, nullIDValue(by))
	if err != nil || ok {
		return err
	}
	return r.missed(ctx, tenantID, id)
}

// MarkNotified reports true for the first call for a revision.
func (r *SSODraftRepository) MarkNotified(ctx context.Context, tenantID, id shared.ID, revision int) (bool, error) {
	return r.touched(ctx, "note sign-in draft notice", `
		UPDATE tenant_sso_drafts SET notified_revision = $3
		 WHERE tenant_id = $1 AND id = $2 AND revision = $3 AND notified_revision IS DISTINCT FROM $3`,
		tenantID.String(), id.String(), revision)
}

// DeleteStaleForPlatform removes drafts of every organization that were not
// changed or tested since before.
func (r *SSODraftRepository) DeleteStaleForPlatform(ctx context.Context, before time.Time, limit int) ([]*ssodraft.Draft, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH stale AS MATERIALIZED (
			SELECT id FROM tenant_sso_drafts WHERE updated_at < $1
			 ORDER BY updated_at LIMIT $2 FOR UPDATE SKIP LOCKED)
		DELETE FROM tenant_sso_drafts
		 WHERE id IN (SELECT id FROM stale)
		RETURNING `+ssoDraftColumns, before, limit)
	if err != nil {
		return nil, fmt.Errorf("remove stale sign-in drafts: %w", err)
	}
	return scanSSODrafts(rows)
}

func (r *SSODraftRepository) touched(ctx context.Context, what, query string, args ...any) (bool, error) {
	res, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, fmt.Errorf("%s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("%s: %w", what, err)
	}
	return n > 0, nil
}

// missed says why a write of one revision matched nothing: the draft is not the
// organization's, or it moved on.
func (r *SSODraftRepository) missed(ctx context.Context, tenantID, id shared.ID) error {
	if _, err := r.Get(ctx, tenantID, id); err != nil {
		return err
	}
	return ssodraft.ErrChanged
}

func scanSSODrafts(rows *sql.Rows) ([]*ssodraft.Draft, error) {
	defer func() { _ = rows.Close() }()
	var out []*ssodraft.Draft
	for rows.Next() {
		d, err := scanSSODraft(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read sign-in drafts: %w", err)
	}
	return out, nil
}

func scanSSODraft(row interface{ Scan(dest ...any) error }) (*ssodraft.Draft, error) {
	var (
		d                                        ssodraft.Draft
		id, tenantID, provider                   string
		directory, preparedBy, testedBy, account sql.NullString
		workspace, sentBackBy                    sql.NullString
		expiresOn, testedAt, sentBackAt          sql.NullTime
		notified                                 sql.NullInt64
	)
	err := row.Scan(&id, &tenantID, &provider, &d.ClientID, &d.SecretEncrypted, &directory, &expiresOn,
		&d.Revision, &preparedBy, &d.PreparedAt, &testedBy, &account, &workspace, &testedAt,
		&sentBackBy, &sentBackAt, &notified, &d.CreatedAt, &d.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ssodraft.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read sign-in draft: %w", err)
	}
	if d.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("read sign-in draft: %w", err)
	}
	if d.TenantID, err = shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("read sign-in draft: %w", err)
	}
	d.Provider = identityprovider.Provider(provider)
	d.DirectoryID = directory.String
	d.SecretExpiresOn = nullTimeValue(expiresOn)
	d.PreparedBy = idOrZero(preparedBy)
	d.SentBackBy = idOrZero(sentBackBy)
	d.SentBackAt = nullTimeValue(sentBackAt)
	d.NotifiedRevision = int(notified.Int64)
	// The person may have been removed since; the test stands without them.
	if testedAt.Valid {
		d.Test = &ssodraft.Test{By: idOrZero(testedBy), Account: account.String,
			WorkspaceDomain: workspace.String, At: testedAt.Time}
	}
	return &d, nil
}

// idOrZero reads a user reference that empties when the user is removed.
func idOrZero(ns sql.NullString) shared.ID {
	if id := parseNullID(ns); id != nil {
		return *id
	}
	return shared.ID{}
}
