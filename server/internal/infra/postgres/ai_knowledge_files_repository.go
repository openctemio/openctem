package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The knowledge workspace: files with one draft each
// (docs/specs/ai-knowledge-workspace.md). Every change takes the folder's
// lock, the one an approval takes, before it reads what it decides on.

// maxFileVersions bounds the history of one file that is listed.
const maxFileVersions = 500

func (r *AIKnowledgeRepository) queryDocuments(ctx context.Context, q string, args ...any) ([]*aiknowledge.Document, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list knowledge documents: %w", err)
	}
	defer rows.Close()
	var out []*aiknowledge.Document
	for rows.Next() {
		d, err := scanKnowledgeDocument(rows)
		if err != nil {
			return nil, fmt.Errorf("scan knowledge document: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListFileVersions lists what the file list shows of each file.
func (r *AIKnowledgeRepository) ListFileVersions(ctx context.Context, tenantID shared.ID) ([]*aiknowledge.Document, error) {
	return r.queryDocuments(ctx, `SELECT `+knowledgeDocumentColumns+` FROM ai_knowledge_documents d
		WHERE tenant_id = $1 AND (status IN ('approved', 'pending') OR (status = 'rejected' AND NOT EXISTS (
		    SELECT 1 FROM ai_knowledge_documents n WHERE n.tenant_id = d.tenant_id AND n.lineage_id = d.lineage_id
		    AND n.version > d.version)))
		ORDER BY lineage_id, version DESC LIMIT 10000`, tenantID)
}

// FileVersions lists the versions of one file.
func (r *AIKnowledgeRepository) FileVersions(ctx context.Context, tenantID, fileID shared.ID) ([]*aiknowledge.Document, error) {
	return r.queryDocuments(ctx, `SELECT `+knowledgeDocumentColumns+` FROM ai_knowledge_documents
		WHERE tenant_id = $1 AND lineage_id = $2 ORDER BY version DESC LIMIT $3`, tenantID, fileID, maxFileVersions)
}

const knowledgeDraftColumns = `tenant_id, lineage_id, source_id, title, bytes, revision, authors::text[], created_by, updated_by,
	created_at, updated_at`

// scanKnowledgeDraft reads the columns above and the stored text.
func scanKnowledgeDraft(row interface{ Scan(...any) error }) (*aiknowledge.Draft, error) {
	var d aiknowledge.Draft
	var authors []string
	var createdBy, updatedBy sql.NullString
	if err := row.Scan(&d.TenantID, &d.FileID, &d.SourceID, &d.Title, &d.Bytes, &d.Revision, pq.Array(&authors),
		&createdBy, &updatedBy, &d.CreatedAt, &d.UpdatedAt, &d.Sealed); err != nil {
		return nil, err
	}
	d.Authors, d.CreatedBy, d.UpdatedBy = parseIDs(authors), parseNullID(createdBy), parseNullID(updatedBy)
	return &d, nil
}

// ListDrafts lists the tenant's drafts without their text.
func (r *AIKnowledgeRepository) ListDrafts(ctx context.Context, tenantID shared.ID) ([]*aiknowledge.Draft, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+knowledgeDraftColumns+`, '' FROM ai_knowledge_drafts
		WHERE tenant_id = $1 ORDER BY lineage_id LIMIT 5000`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list knowledge drafts: %w", err)
	}
	defer rows.Close()
	var out []*aiknowledge.Draft
	for rows.Next() {
		d, err := scanKnowledgeDraft(rows)
		if err != nil {
			return nil, fmt.Errorf("scan knowledge draft: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDraft reads a file's draft with its stored text; nil when it has none.
func (r *AIKnowledgeRepository) GetDraft(ctx context.Context, tenantID, fileID shared.ID) (*aiknowledge.Draft, error) {
	d, err := scanKnowledgeDraft(r.db.QueryRowContext(ctx, `SELECT `+knowledgeDraftColumns+`, content_enc
		FROM ai_knowledge_drafts WHERE tenant_id = $1 AND lineage_id = $2`, tenantID, fileID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // no draft is an answer, not a failure
	}
	if err != nil {
		return nil, fmt.Errorf("get knowledge draft: %w", err)
	}
	return d, nil
}

// SealedDrafts reads the stored text of drafts one row at a time.
func (r *AIKnowledgeRepository) SealedDrafts(ctx context.Context, tenantID shared.ID, fileIDs []shared.ID,
	fn func(fileID shared.ID, sealed string) error,
) error {
	if len(fileIDs) == 0 {
		return nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT lineage_id, content_enc FROM ai_knowledge_drafts
		WHERE tenant_id = $1 AND lineage_id = ANY($2::uuid[])`, tenantID, pq.Array(idTexts(fileIDs)))
	if err != nil {
		return fmt.Errorf("read knowledge drafts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id shared.ID
		var sealed string
		if err := rows.Scan(&id, &sealed); err != nil {
			return fmt.Errorf("scan knowledge draft text: %w", err)
		}
		if err := fn(id, sealed); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *AIKnowledgeRepository) queryIDs(ctx context.Context, what, q string, args ...any) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// MemberSources lists the folders of the user's teams.
func (r *AIKnowledgeRepository) MemberSources(ctx context.Context, tenantID, userID shared.ID) ([]shared.ID, error) {
	return r.queryIDs(ctx, "list knowledge folders of a member", `SELECT s.id FROM ai_knowledge_sources s
		WHERE s.tenant_id = $1 AND s.visibility = 'teams' AND `+fmt.Sprintf(knowledgeTeamMemberSQL, "$2"), tenantID, userID)
}

// UserNames names members of the organization; anybody else stays unnamed.
func (r *AIKnowledgeRepository) UserNames(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]string, error) {
	out := map[shared.ID]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT u.id, COALESCE(NULLIF(u.name, ''), u.email) FROM users u
		JOIN tenant_members m ON m.user_id = u.id AND m.tenant_id = $1
		WHERE u.id = ANY($2::uuid[])`, tenantID, pq.Array(idTexts(ids)))
	if err != nil {
		return nil, fmt.Errorf("name knowledge authors: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id shared.ID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("scan knowledge author: %w", err)
		}
		out[id] = name
	}
	return out, rows.Err()
}

// SearchFiles finds files by name or by text. Drafts are not searched here:
// their text is encrypted, and who may read them is the service's decision.
// The lateral join reads the passages file by file; an EXISTS here makes the
// planner read the passages of every organization.
func (r *AIKnowledgeRepository) SearchFiles(ctx context.Context, tenantID shared.ID, query string, inUseOnly bool) ([]shared.ID, error) {
	like := "%" + escapeLikePattern(query) + "%"
	return r.queryIDs(ctx, "search knowledge files", `
		SELECT DISTINCT d.lineage_id FROM ai_knowledge_documents d
		LEFT JOIN LATERAL (SELECT true AS found FROM ai_knowledge_chunks c
		    WHERE c.tenant_id = d.tenant_id AND c.document_id = d.id AND (c.title ILIKE $3 OR c.body ILIKE $3) LIMIT 1) c ON true
		WHERE d.tenant_id = $1 AND (d.status = 'approved' OR (NOT $2 AND d.status IN ('pending', 'rejected')))
		  AND (d.title ILIKE $3 OR c.found)
		LIMIT 5000`, tenantID, inUseOnly, like)
}

// ReadVersion reads one version with its text and the digest of exactly that:
// every statement sees the same state.
func (r *AIKnowledgeRepository) ReadVersion(ctx context.Context, tenantID, fileID, versionID shared.ID) (*aiknowledge.StoredText, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	doc, err := scanKnowledgeDocument(tx.QueryRowContext(ctx, `SELECT `+knowledgeDocumentColumns+` FROM ai_knowledge_documents
		WHERE tenant_id = $1 AND id = $2 AND lineage_id = $3`, tenantID, versionID, fileID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, aiknowledge.ErrDocumentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read knowledge version: %w", err)
	}
	out := &aiknowledge.StoredText{Document: doc}
	asApproved := false
	if out.Digest, asApproved, err = versionDigest(ctx, tx, tenantID, versionID); err != nil {
		return nil, err
	}
	out.Altered = doc.Status == aiknowledge.DocumentApproved && !asApproved
	if out.Content, err = versionContent(ctx, tx, tenantID, versionID); err != nil || out.Content != nil {
		return out, err
	}
	out.Chunks, err = versionChunks(ctx, tx, tenantID, versionID)
	return out, err
}

func versionDigest(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) (digest string, asApproved bool, err error) {
	if err := tx.QueryRowContext(ctx, `SELECT `+knowledgeDigestSQL+` AS digest, `+knowledgeAsApprovedSQL+` AS as_approved
		FROM ai_knowledge_documents d WHERE d.tenant_id = $1 AND d.id = $2`, tenantID, id).Scan(&digest, &asApproved); err != nil {
		return "", false, fmt.Errorf("compute knowledge digest: %w", err)
	}
	return digest, asApproved, nil
}

// versionContent is the text as written; nil when only its chunks were kept.
func versionContent(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) (*string, error) {
	var content sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT content FROM ai_knowledge_documents WHERE tenant_id = $1 AND id = $2`,
		tenantID, id).Scan(&content); err != nil {
		return nil, fmt.Errorf("read knowledge text: %w", err)
	}
	if !content.Valid {
		return nil, nil //nolint:nilnil // an old version without its text is an answer
	}
	return &content.String, nil
}

func versionChunks(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) ([]aiknowledge.Chunk, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ordinal, title, body FROM ai_knowledge_chunks
		WHERE tenant_id = $1 AND document_id = $2 ORDER BY ordinal`, tenantID, id)
	if err != nil {
		return nil, fmt.Errorf("read knowledge sections: %w", err)
	}
	defer rows.Close()
	var out []aiknowledge.Chunk
	for rows.Next() {
		var c aiknowledge.Chunk
		if err := rows.Scan(&c.Ordinal, &c.Title, &c.Body); err != nil {
			return nil, fmt.Errorf("scan knowledge section: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// inTx runs fn in a transaction.
func (r *AIKnowledgeRepository) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// lockFolder locks a folder and reads its state.
func lockFolder(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) (aiknowledge.SourceStatus, *shared.ID, error) {
	var status string
	var createdBy sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT status, created_by FROM ai_knowledge_sources WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		tenantID, id).Scan(&status, &createdBy)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, aiknowledge.ErrSourceNotFound
	}
	if err != nil {
		return "", nil, fmt.Errorf("lock knowledge source: %w", err)
	}
	return aiknowledge.SourceStatus(status), parseNullID(createdBy), nil
}

// folderOf reads the folder a file is in now.
func folderOf(ctx context.Context, tx *sql.Tx, tenantID, fileID shared.ID) (shared.ID, error) {
	var id shared.ID
	err := tx.QueryRowContext(ctx, `
		SELECT source_id FROM ai_knowledge_documents WHERE tenant_id = $1 AND lineage_id = $2
		UNION ALL
		SELECT source_id FROM ai_knowledge_drafts WHERE tenant_id = $1 AND lineage_id = $2
		LIMIT 1`, tenantID, fileID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return id, aiknowledge.ErrDocumentNotFound
	}
	if err != nil {
		return id, fmt.Errorf("find knowledge folder: %w", err)
	}
	return id, nil
}

// lockFile locks the folder a file is in, and refuses when the file left it
// in between.
func lockFile(ctx context.Context, tx *sql.Tx, tenantID, fileID shared.ID) (shared.ID, aiknowledge.SourceStatus, *shared.ID, error) {
	folder, err := folderOf(ctx, tx, tenantID, fileID)
	if err != nil {
		return folder, "", nil, err
	}
	status, by, err := lockFolder(ctx, tx, tenantID, folder)
	if err != nil {
		return folder, "", nil, err
	}
	now, err := folderOf(ctx, tx, tenantID, fileID)
	if err != nil {
		return folder, "", nil, err
	}
	if now != folder {
		return folder, "", nil, aiknowledge.ErrStateChanged
	}
	return folder, status, by, nil
}

// nameTaken refuses a name another file of the folder has, in use, waiting,
// rejected or as a draft. The folder is locked.
func nameTaken(ctx context.Context, tx *sql.Tx, tenantID, sourceID, fileID shared.ID, title string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_knowledge_documents
		    WHERE tenant_id = $1 AND source_id = $2 AND lineage_id <> $3 AND status <> 'superseded' AND lower(title) = lower($4))
		  OR EXISTS (SELECT 1 FROM ai_knowledge_drafts
		    WHERE tenant_id = $1 AND source_id = $2 AND lineage_id <> $3 AND lower(title) = lower($4))`,
		tenantID, sourceID, fileID, title).Scan(&taken); err != nil {
		return fmt.Errorf("check knowledge file name: %w", err)
	}
	if taken {
		return aiknowledge.ErrFileNameTaken
	}
	return nil
}

// WriteDraft creates or replaces a draft at the revision its writer read.
func (r *AIKnowledgeRepository) WriteDraft(ctx context.Context, w aiknowledge.DraftWrite) (bool, error) {
	joined := false
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		folder := w.SourceID
		if w.NewFile {
			status, _, err := lockFolder(ctx, tx, w.TenantID, folder)
			if err != nil {
				return err
			}
			if status != aiknowledge.SourcePending && status != aiknowledge.SourceApproved {
				return aiknowledge.ErrFolderOff
			}
		} else {
			var err error
			if folder, _, _, err = lockFile(ctx, tx, w.TenantID, w.FileID); err != nil {
				return err
			}
		}
		var had bool
		var title sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT revision = $3 AND $4 = ANY(authors), title FROM ai_knowledge_drafts
			WHERE tenant_id = $1 AND lineage_id = $2`, w.TenantID, w.FileID, w.Revision, w.By).Scan(&had, &title)
		switch {
		case errors.Is(err, sql.ErrNoRows) && w.Revision != 0, err == nil && w.Revision == 0:
			return aiknowledge.ErrDraftChanged
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("read knowledge draft: %w", err)
		}
		if title.String != w.Title {
			if err := nameTaken(ctx, tx, w.TenantID, folder, w.FileID, w.Title); err != nil {
				return err
			}
		}
		from, err := unapprovedAuthors(ctx, tx, w)
		if err != nil {
			return err
		}
		joined = !had
		if w.Revision == 0 {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO ai_knowledge_drafts (tenant_id, lineage_id, source_id, title, content_enc, bytes, authors, created_by, updated_by)
				VALUES ($1, $2, $3, $4, $5, $6, $7::uuid[], $8, $8)`,
				w.TenantID, w.FileID, folder, w.Title, w.Sealed, w.Bytes, pq.Array(from), w.By); err != nil {
				return fmt.Errorf("insert knowledge draft: %w", err)
			}
			return nil
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE ai_knowledge_drafts SET title = $4, content_enc = $5, bytes = $6, revision = revision + 1, updated_by = $7,
			       updated_at = now(), authors = ARRAY(SELECT DISTINCT a FROM unnest(authors || $8::uuid[]) a)
			WHERE tenant_id = $1 AND lineage_id = $2 AND revision = $3`,
			w.TenantID, w.FileID, w.Revision, w.Title, w.Sealed, w.Bytes, w.By, pq.Array(from))
		if err != nil {
			return fmt.Errorf("update knowledge draft: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return aiknowledge.ErrDraftChanged
		}
		return nil
	})
	return joined, err
}

// unapprovedAuthors is the writer and everybody who wrote text of the file
// that nobody has approved: a draft that starts from such text is theirs too,
// so none of them can approve it as somebody else's work. A version counts
// as approved once it was decided on and served.
func unapprovedAuthors(ctx context.Context, tx *sql.Tx, w aiknowledge.DraftWrite) ([]string, error) {
	var out []string
	err := tx.QueryRowContext(ctx, `
		WITH open AS (
		    SELECT d.authors, d.created_by FROM ai_knowledge_documents d
		    WHERE d.tenant_id = $1 AND d.lineage_id = $2
		      AND (d.status IN ('pending', 'rejected') OR (d.status = 'superseded' AND d.decided_at IS NULL))
		      AND (d.id = $5 OR ($4 AND d.version > COALESCE((SELECT max(a.version) FROM ai_knowledge_documents a
		              WHERE a.tenant_id = d.tenant_id AND a.lineage_id = d.lineage_id AND a.status = 'approved'), 0))))
		SELECT ARRAY(SELECT DISTINCT a::text FROM (
		    SELECT unnest(authors) FROM open UNION SELECT created_by FROM open UNION SELECT $3::uuid) x(a) WHERE a IS NOT NULL)`,
		w.TenantID, w.FileID, w.By, w.Revision == 0, nullID(w.From)).Scan(pq.Array(&out))
	if err != nil {
		return nil, fmt.Errorf("read knowledge authors: %w", err)
	}
	return out, nil
}

// DiscardDraft deletes a draft at the revision the person saw.
func (r *AIKnowledgeRepository) DiscardDraft(ctx context.Context, tenantID, fileID shared.ID, revision int) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		if _, _, _, err := lockFile(ctx, tx, tenantID, fileID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM ai_knowledge_drafts WHERE tenant_id = $1 AND lineage_id = $2 AND revision = $3`,
			tenantID, fileID, revision)
		if err != nil {
			return fmt.Errorf("discard knowledge draft: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return aiknowledge.ErrDraftChanged
		}
		return nil
	})
}

// SendDraft stores the draft's text as the next waiting version and removes
// the draft. A version that was still waiting is replaced by it.
func (r *AIKnowledgeRepository) SendDraft(ctx context.Context, in aiknowledge.NewDocument, revision int) error {
	d := in.Document
	return r.inTx(ctx, func(tx *sql.Tx) error {
		folder, status, _, err := lockFile(ctx, tx, d.TenantID, d.LineageID)
		if err != nil {
			return err
		}
		if status != aiknowledge.SourcePending && status != aiknowledge.SourceApproved {
			return aiknowledge.ErrFolderOff
		}
		var authors []string
		err = tx.QueryRowContext(ctx, `DELETE FROM ai_knowledge_drafts WHERE tenant_id = $1 AND lineage_id = $2 AND revision = $3
			RETURNING authors::text[]`, d.TenantID, d.LineageID, revision).Scan(pq.Array(&authors))
		if errors.Is(err, sql.ErrNoRows) {
			return aiknowledge.ErrDraftChanged
		}
		if err != nil {
			return fmt.Errorf("take knowledge draft: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_knowledge_documents SET status = 'superseded', updated_at = now()
			WHERE tenant_id = $1 AND lineage_id = $2 AND status = 'pending'`, d.TenantID, d.LineageID); err != nil {
			return fmt.Errorf("replace waiting version: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) + 1 FROM ai_knowledge_documents
			WHERE tenant_id = $1 AND lineage_id = $2`, d.TenantID, d.LineageID).Scan(&d.Version); err != nil {
			return fmt.Errorf("next knowledge version: %w", err)
		}
		d.SourceID, d.Authors = folder, parseIDs(authors)
		return insertKnowledgeVersion(ctx, tx, in)
	})
}

// MoveFile moves a file. Text that was approved for one folder is not
// approved for another: it waits again, and the mover counts as an author.
func (r *AIKnowledgeRepository) MoveFile(ctx context.Context, tenantID, fileID, to, by shared.ID, draftRevision int) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		from, err := folderOf(ctx, tx, tenantID, fileID)
		if err != nil {
			return err
		}
		if from == to {
			return fmt.Errorf("%w: the file is in this folder", shared.ErrValidation)
		}
		// Both folders, always in the same order: two moves cannot block each
		// other.
		first, second := from, to
		if strings.Compare(first.String(), second.String()) > 0 {
			first, second = second, first
		}
		for _, id := range []shared.ID{first, second} {
			status, _, err := lockFolder(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			if id == to && status != aiknowledge.SourcePending && status != aiknowledge.SourceApproved {
				return aiknowledge.ErrFolderOff
			}
		}
		if now, err := folderOf(ctx, tx, tenantID, fileID); err != nil {
			return err
		} else if now != from {
			return aiknowledge.ErrStateChanged
		}
		if err := sameDraft(ctx, tx, tenantID, fileID, draftRevision); err != nil {
			return err
		}
		titles, err := fileTitles(ctx, tx, tenantID, fileID)
		if err != nil {
			return err
		}
		for _, t := range titles {
			if err := nameTaken(ctx, tx, tenantID, to, fileID, t); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE ai_knowledge_documents d SET
			    source_id = $3, updated_at = now(),
			    status = CASE WHEN d.status <> 'approved' THEN d.status
			                  WHEN EXISTS (SELECT 1 FROM ai_knowledge_documents p WHERE p.tenant_id = d.tenant_id
			                       AND p.lineage_id = d.lineage_id AND p.status = 'pending') THEN 'superseded'
			                  ELSE 'pending' END,
			    decided_by = CASE WHEN d.status = 'approved' AND NOT EXISTS (SELECT 1 FROM ai_knowledge_documents p
			                       WHERE p.tenant_id = d.tenant_id AND p.lineage_id = d.lineage_id AND p.status = 'pending')
			                  THEN NULL ELSE d.decided_by END,
			    decided_at = CASE WHEN d.status = 'approved' AND NOT EXISTS (SELECT 1 FROM ai_knowledge_documents p
			                       WHERE p.tenant_id = d.tenant_id AND p.lineage_id = d.lineage_id AND p.status = 'pending')
			                  THEN NULL ELSE d.decided_at END,
			    authors = CASE WHEN d.status IN ('approved', 'pending') AND NOT ($4 = ANY(d.authors))
			                  THEN d.authors || $4::uuid ELSE d.authors END
			WHERE d.tenant_id = $1 AND d.lineage_id = $2`, tenantID, fileID, to, by); err != nil {
			return fmt.Errorf("move knowledge versions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_knowledge_drafts SET source_id = $3, updated_at = now(),
			    authors = CASE WHEN $4 = ANY(authors) THEN authors ELSE authors || $4::uuid END
			WHERE tenant_id = $1 AND lineage_id = $2`, tenantID, fileID, to, by); err != nil {
			return fmt.Errorf("move knowledge draft: %w", err)
		}
		return nil
	})
}

// sameDraft refuses a change when the file's draft is not the one the person
// was allowed to open (0: none). The folder is locked, so none can appear.
func sameDraft(ctx context.Context, tx *sql.Tx, tenantID, fileID shared.ID, revision int) error {
	var rev int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(revision), 0) FROM ai_knowledge_drafts
		WHERE tenant_id = $1 AND lineage_id = $2`, tenantID, fileID).Scan(&rev); err != nil {
		return fmt.Errorf("check knowledge draft: %w", err)
	}
	if rev != revision {
		return aiknowledge.ErrDraftChanged
	}
	return nil
}

func fileTitles(ctx context.Context, tx *sql.Tx, tenantID, fileID shared.ID) ([]string, error) {
	var out []string
	if err := tx.QueryRowContext(ctx, `SELECT ARRAY(
		SELECT title::text FROM ai_knowledge_documents WHERE tenant_id = $1 AND lineage_id = $2 AND status <> 'superseded'
		UNION SELECT title::text FROM ai_knowledge_drafts WHERE tenant_id = $1 AND lineage_id = $2)`,
		tenantID, fileID).Scan(pq.Array(&out)); err != nil {
		return nil, fmt.Errorf("read knowledge file names: %w", err)
	}
	return out, nil
}

// ApproveVersion approves exactly one waiting version. Who wrote it is read
// here, under the folder's lock: a move that made the approver an author in
// between is seen.
func (r *AIKnowledgeRepository) ApproveVersion(ctx context.Context, d aiknowledge.VersionDecision) (bool, error) {
	self := false
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		folder, status, folderBy, err := lockFile(ctx, tx, d.TenantID, d.FileID)
		if err != nil {
			return err
		}
		if status != aiknowledge.SourcePending && status != aiknowledge.SourceApproved {
			return aiknowledge.ErrFolderOff
		}
		doc, err := lockVersion(ctx, tx, d)
		if errors.Is(err, aiknowledge.ErrStateChanged) {
			return replacedOrDecided(ctx, tx, d)
		}
		if err != nil {
			return err
		}
		self = doc.WrittenBy(d.By) || (status == aiknowledge.SourcePending && folderBy != nil && *folderBy == d.By)
		if self && !d.AllowSelf {
			return aiknowledge.ErrSelfDecision
		}
		if doc.Quarantined && !d.AckQuarantine {
			return aiknowledge.ErrNeedsAck
		}
		n, err := approvePendingVersions(ctx, tx, d.TenantID, folder, d.By, d.AckQuarantine, []shared.ID{d.VersionID}, d.Digest)
		if err != nil {
			return err
		}
		if n == 0 {
			return aiknowledge.ErrTextChanged
		}
		// An older version still waiting would bring old text back later.
		if _, err := tx.ExecContext(ctx, `UPDATE ai_knowledge_documents SET status = 'superseded', updated_at = now()
			WHERE tenant_id = $1 AND lineage_id = $2 AND status = 'pending' AND version < $3`,
			d.TenantID, d.FileID, doc.Version); err != nil {
			return fmt.Errorf("replace older waiting versions: %w", err)
		}
		if status == aiknowledge.SourcePending {
			if _, err := tx.ExecContext(ctx, `UPDATE ai_knowledge_sources SET status = 'approved', decided_by = $3, decided_at = now(),
				self_approved = $4, rejected_reason = NULL, updated_at = now()
				WHERE tenant_id = $1 AND id = $2`, d.TenantID, folder, d.By, self); err != nil {
				return fmt.Errorf("approve knowledge source: %w", err)
			}
		}
		return nil
	})
	return self, err
}

// replacedOrDecided says why a version no longer waits: another text of the
// file waits in its place, or somebody decided on it.
func replacedOrDecided(ctx context.Context, tx *sql.Tx, d aiknowledge.VersionDecision) error {
	var waits bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_knowledge_documents
		WHERE tenant_id = $1 AND lineage_id = $2 AND status = 'pending')`, d.TenantID, d.FileID).Scan(&waits); err != nil {
		return fmt.Errorf("find waiting version: %w", err)
	}
	if waits {
		return aiknowledge.ErrTextChanged
	}
	return aiknowledge.ErrStateChanged
}

// lockVersion reads a waiting version of the file under the folder's lock.
func lockVersion(ctx context.Context, tx *sql.Tx, d aiknowledge.VersionDecision) (*aiknowledge.Document, error) {
	doc, err := scanKnowledgeDocument(tx.QueryRowContext(ctx, `SELECT `+knowledgeDocumentColumns+`
		FROM ai_knowledge_documents WHERE tenant_id = $1 AND id = $2 AND lineage_id = $3 FOR UPDATE`,
		d.TenantID, d.VersionID, d.FileID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, aiknowledge.ErrDocumentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lock knowledge version: %w", err)
	}
	if doc.Status != aiknowledge.DocumentPending {
		return nil, aiknowledge.ErrStateChanged
	}
	return doc, nil
}

// RejectVersion rejects exactly one waiting version, with its reason.
func (r *AIKnowledgeRepository) RejectVersion(ctx context.Context, d aiknowledge.VersionDecision) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		if _, _, _, err := lockFile(ctx, tx, d.TenantID, d.FileID); err != nil {
			return err
		}
		if _, err := lockVersion(ctx, tx, d); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_knowledge_documents SET status = 'rejected', decided_by = $3, decided_at = now(),
			rejected_reason = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
			d.TenantID, d.VersionID, d.By, nullString(d.Reason)); err != nil {
			return fmt.Errorf("reject knowledge version: %w", err)
		}
		return nil
	})
}

// DeleteFile removes every version of a file and its draft.
func (r *AIKnowledgeRepository) DeleteFile(ctx context.Context, tenantID, fileID shared.ID, draftRevision int) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		if _, _, _, err := lockFile(ctx, tx, tenantID, fileID); err != nil {
			return err
		}
		if err := sameDraft(ctx, tx, tenantID, fileID, draftRevision); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ai_knowledge_drafts WHERE tenant_id = $1 AND lineage_id = $2`, tenantID, fileID); err != nil {
			return fmt.Errorf("delete knowledge draft: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ai_knowledge_documents WHERE tenant_id = $1 AND lineage_id = $2`, tenantID, fileID); err != nil {
			return fmt.Errorf("delete knowledge file: %w", err)
		}
		return nil
	})
}

// SourceReaders lists the active AI agents with what decides whether they
// may retrieve the folder.
func (r *AIKnowledgeRepository) SourceReaders(ctx context.Context, tenantID, sourceID shared.ID) ([]aiknowledge.Reader, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.user_id, u.name, a.data_class_ceiling, `+fmt.Sprintf(knowledgeTeamMemberSQL, "a.user_id")+`
		FROM ai_agents a
		JOIN users u ON u.id = a.user_id
		JOIN ai_knowledge_sources s ON s.tenant_id = a.tenant_id AND s.id = $2
		WHERE a.tenant_id = $1 AND a.status = 'active'
		ORDER BY lower(u.name), a.user_id LIMIT 500`, tenantID, sourceID)
	if err != nil {
		return nil, fmt.Errorf("list knowledge readers: %w", err)
	}
	defer rows.Close()
	var out []aiknowledge.Reader
	for rows.Next() {
		var x aiknowledge.Reader
		if err := rows.Scan(&x.ID, &x.Name, &x.Ceiling, &x.Member); err != nil {
			return nil, fmt.Errorf("scan knowledge reader: %w", err)
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
