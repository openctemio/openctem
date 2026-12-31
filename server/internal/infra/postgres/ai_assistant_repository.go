package postgres

// In-product assistant storage (docs/architecture/ai-assistant.md).
//
// Security model: a conversation belongs to one person in one tenant. Every
// statement filters on tenant_id AND user_id, reads, writes and deletes
// alike, so no caller (an administrator included) can reach another
// person's conversation through this repository; an absent conversation and
// another person's both answer assistant.ErrNotFound. Only the retention
// sweep crosses tenants, and it only deletes expired rows.

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIAssistantRepository stores assistant conversations.
type AIAssistantRepository struct {
	db *DB
}

// NewAIAssistantRepository creates the repository.
func NewAIAssistantRepository(db *DB) *AIAssistantRepository {
	return &AIAssistantRepository{db: db}
}

var _ assistant.Repository = (*AIAssistantRepository)(nil)

// CreateConversation inserts c.
func (r *AIAssistantRepository) CreateConversation(ctx context.Context, c *assistant.Conversation) error {
	const q = `
		INSERT INTO ai_assistant_conversations (id, tenant_id, user_id, title, created_at, updated_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $5, $6)`
	if _, err := r.db.ExecContext(ctx, q, c.ID.String(), c.TenantID.String(), c.UserID.String(),
		assistant.CleanTitle(c.Title), c.CreatedAt, c.ExpiresAt); err != nil {
		return fmt.Errorf("create assistant conversation: %w", err)
	}
	return nil
}

const aiAssistantConversationColumns = `id, tenant_id, user_id, title, created_at, updated_at, expires_at`

func scanAIAssistantConversation(s interface{ Scan(dest ...any) error }) (*assistant.Conversation, error) {
	var c assistant.Conversation
	var id, tid, uid string
	if err := s.Scan(&id, &tid, &uid, &c.Title, &c.CreatedAt, &c.UpdatedAt, &c.ExpiresAt); err != nil {
		return nil, err
	}
	var err error
	if c.ID, err = shared.IDFromString(id); err != nil {
		return nil, err
	}
	if c.TenantID, err = shared.IDFromString(tid); err != nil {
		return nil, err
	}
	if c.UserID, err = shared.IDFromString(uid); err != nil {
		return nil, err
	}
	return &c, nil
}

// GetConversation returns the person's conversation.
func (r *AIAssistantRepository) GetConversation(ctx context.Context, tenantID, userID, id shared.ID) (*assistant.Conversation, error) {
	q := `SELECT ` + aiAssistantConversationColumns + ` FROM ai_assistant_conversations
		WHERE tenant_id = $1 AND user_id = $2 AND id = $3`
	c, err := scanAIAssistantConversation(r.db.QueryRowContext(ctx, q, tenantID.String(), userID.String(), id.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, assistant.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get assistant conversation: %w", err)
	}
	return c, nil
}

// aiAssistantCursor is a keyset position: the last row's updated_at and id.
type aiAssistantCursor struct {
	At time.Time `json:"t"`
	ID string    `json:"i"`
}

func encodeAIAssistantCursor(c *assistant.Conversation) string {
	b, _ := json.Marshal(aiAssistantCursor{At: c.UpdatedAt, ID: c.ID.String()})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeAIAssistantCursor(s string) (*aiAssistantCursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cursor", shared.ErrValidation)
	}
	var c aiAssistantCursor
	if err := json.Unmarshal(b, &c); err != nil || c.At.IsZero() {
		return nil, fmt.Errorf("%w: invalid cursor", shared.ErrValidation)
	}
	if _, err := shared.IDFromString(c.ID); err != nil {
		return nil, fmt.Errorf("%w: invalid cursor", shared.ErrValidation)
	}
	return &c, nil
}

// ListConversations pages the person's conversations, newest first, on the
// (tenant_id, user_id, updated_at DESC, id DESC) index.
func (r *AIAssistantRepository) ListConversations(ctx context.Context, tenantID, userID shared.ID, cursor string, limit int) (assistant.Page, error) {
	if limit <= 0 || limit > assistant.MaxListLimit {
		limit = assistant.MaxListLimit
	}
	cur, err := decodeAIAssistantCursor(cursor)
	if err != nil {
		return assistant.Page{}, err
	}
	args := []any{tenantID.String(), userID.String()}
	where := `tenant_id = $1 AND user_id = $2`
	if cur != nil {
		args = append(args, cur.At, cur.ID)
		where += ` AND (updated_at, id) < ($3, $4)`
	}
	args = append(args, limit+1)
	q := fmt.Sprintf(`SELECT %s FROM ai_assistant_conversations WHERE %s
		ORDER BY updated_at DESC, id DESC LIMIT $%d`, aiAssistantConversationColumns, where, len(args))
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return assistant.Page{}, fmt.Errorf("list assistant conversations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]*assistant.Conversation, 0, limit+1)
	for rows.Next() {
		c, err := scanAIAssistantConversation(rows)
		if err != nil {
			return assistant.Page{}, fmt.Errorf("scan assistant conversation: %w", err)
		}
		items = append(items, c)
	}
	if err := rows.Err(); err != nil {
		return assistant.Page{}, fmt.Errorf("list assistant conversations: %w", err)
	}
	page := assistant.Page{Items: items}
	if len(items) > limit {
		page.Items = items[:limit]
		page.Next = encodeAIAssistantCursor(items[limit-1])
	}
	return page, nil
}

// AppendMessage stores m and moves its conversation forward, in one
// transaction. The update runs first and names the person, so a message is
// never added to another person's conversation.
func (r *AIAssistantRepository) AppendMessage(ctx context.Context, m *assistant.Message, expiresAt time.Time) error {
	if err := m.Validate(); err != nil {
		return err
	}
	citations, err := json.Marshal(nonNilCitations(m.Citations))
	if err != nil {
		return fmt.Errorf("encode citations: %w", err)
	}
	steps, err := json.Marshal(nonNilSteps(m.Steps))
	if err != nil {
		return fmt.Errorf("encode steps: %w", err)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE ai_assistant_conversations SET updated_at = $4, expires_at = GREATEST(expires_at, $5)
		WHERE tenant_id = $1 AND user_id = $2 AND id = $3`,
		m.TenantID.String(), m.UserID.String(), m.ConversationID.String(), m.CreatedAt, expiresAt)
	if err != nil {
		return fmt.Errorf("touch assistant conversation: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return assistant.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ai_assistant_messages (id, conversation_id, tenant_id, user_id, role, content, page, citations, steps,
			status, unchecked_numbers, provider, model, prompt_tokens, completion_tokens, sent_prompt, created_at, data_class)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, NULLIF($18, ''))`,
		m.ID.String(), m.ConversationID.String(), m.TenantID.String(), m.UserID.String(), string(m.Role), m.Content, m.Page,
		citations, steps, string(m.Status), m.UncheckedNumbers, m.Provider, m.Model, m.PromptTokens, m.CompletionTokens,
		m.SentPrompt, m.CreatedAt, string(m.DataClass)); err != nil {
		return fmt.Errorf("insert assistant message: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func nonNilCitations(c []assistant.Citation) []assistant.Citation {
	if c == nil {
		return []assistant.Citation{}
	}
	return c
}

func nonNilSteps(s []assistant.Step) []assistant.Step {
	if s == nil {
		return []assistant.Step{}
	}
	return s
}

// ListMessages returns the newest limit messages of the person's
// conversation, oldest first.
func (r *AIAssistantRepository) ListMessages(ctx context.Context, tenantID, userID, conversationID shared.ID, limit int) ([]*assistant.Message, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	const q = `
		SELECT id, conversation_id, tenant_id, user_id, role, content, page, citations, steps, status, unchecked_numbers,
		       provider, model, prompt_tokens, completion_tokens, sent_prompt, created_at, data_class
		FROM (
			SELECT id, conversation_id, tenant_id, user_id, role, content, page, citations, steps, status, unchecked_numbers,
			       provider, model, prompt_tokens, completion_tokens, sent_prompt, created_at, data_class
			FROM ai_assistant_messages
			WHERE tenant_id = $1 AND user_id = $2 AND conversation_id = $3
			ORDER BY created_at DESC, id DESC LIMIT $4
		) newest
		ORDER BY created_at, id`
	rows, err := r.db.QueryContext(ctx, q, tenantID.String(), userID.String(), conversationID.String(), limit)
	if err != nil {
		return nil, fmt.Errorf("list assistant messages: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]*assistant.Message, 0, 16)
	for rows.Next() {
		var m assistant.Message
		var id, cid, tid, uid, role, status string
		var citations, steps []byte
		var sent, class sql.NullString
		if err := rows.Scan(&id, &cid, &tid, &uid, &role, &m.Content, &m.Page, &citations, &steps, &status, &m.UncheckedNumbers,
			&m.Provider, &m.Model, &m.PromptTokens, &m.CompletionTokens, &sent, &m.CreatedAt, &class); err != nil {
			return nil, fmt.Errorf("scan assistant message: %w", err)
		}
		m.ID, _ = shared.IDFromString(id)
		m.ConversationID, _ = shared.IDFromString(cid)
		m.TenantID, _ = shared.IDFromString(tid)
		m.UserID, _ = shared.IDFromString(uid)
		m.Role, m.Status, m.DataClass = assistant.Role(role), assistant.Status(status), aidom.DataClass(class.String)
		if err := json.Unmarshal(citations, &m.Citations); err != nil {
			return nil, fmt.Errorf("decode citations: %w", err)
		}
		if err := json.Unmarshal(steps, &m.Steps); err != nil {
			return nil, fmt.Errorf("decode steps: %w", err)
		}
		if sent.Valid {
			s := sent.String
			m.SentPrompt = &s
		}
		out = append(out, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list assistant messages: %w", err)
	}
	return out, nil
}

// DeleteConversation deletes the person's conversation (its messages go
// with it).
func (r *AIAssistantRepository) DeleteConversation(ctx context.Context, tenantID, userID, id shared.ID) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM ai_assistant_conversations WHERE tenant_id = $1 AND user_id = $2 AND id = $3`,
		tenantID.String(), userID.String(), id.String())
	if err != nil {
		return fmt.Errorf("delete assistant conversation: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return assistant.ErrNotFound
	}
	return nil
}

// DeleteAllConversations deletes every conversation of the person in the
// tenant.
func (r *AIAssistantRepository) DeleteAllConversations(ctx context.Context, tenantID, userID shared.ID) (int64, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM ai_assistant_conversations WHERE tenant_id = $1 AND user_id = $2`,
		tenantID.String(), userID.String())
	if err != nil {
		return 0, fmt.Errorf("delete assistant conversations: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DeleteExpired deletes at most batch expired conversations, oldest first,
// on the expires_at index.
func (r *AIAssistantRepository) DeleteExpired(ctx context.Context, now time.Time, batch int) (int64, error) {
	if batch <= 0 {
		batch = 1000
	}
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM ai_assistant_conversations WHERE id = ANY(ARRAY(
			SELECT id FROM ai_assistant_conversations WHERE expires_at < $1 ORDER BY expires_at LIMIT $2
		))`, now, batch)
	if err != nil {
		return 0, fmt.Errorf("delete expired assistant conversations: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// GetAssistant reads the organization's assistant settings; no row or {} is
// the default.
func (r *TenantAISettingsRepository) GetAssistant(ctx context.Context, tenantID shared.ID) (assistant.Settings, error) {
	var raw []byte
	err := r.db.QueryRowContext(ctx, `SELECT assistant FROM tenant_ai_settings WHERE tenant_id = $1`, tenantID.String()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return assistant.DefaultSettings(), nil
	}
	if err != nil {
		return assistant.Settings{}, fmt.Errorf("read assistant settings: %w", err)
	}
	return decodeAssistant(raw)
}

func decodeAssistant(raw []byte) (assistant.Settings, error) {
	var st assistant.StoredSettings
	if err := json.Unmarshal(raw, &st); err != nil {
		return assistant.Settings{}, fmt.Errorf("decode assistant settings: %w", err)
	}
	return assistant.FromStored(st), nil
}

// SaveAssistant writes the assistant settings only. A missing settings row is
// created with the column defaults (AI stays off until an administrator
// consents); the row's updated_at is left alone, so a concurrent edit of the
// provider settings is not reported as a conflict. A shorter retention
// applies to the conversations kept already, in the same transaction. It is
// written only while the settings are still before.
func (r *TenantAISettingsRepository) SaveAssistant(ctx context.Context, tenantID shared.ID, before, next assistant.Settings) (bool, error) {
	raw, err := json.Marshal(next.ToStored())
	if err != nil {
		return false, fmt.Errorf("encode assistant settings: %w", err)
	}
	return r.inLockedSettings(ctx, tenantID, func(tx *sql.Tx) (bool, error) {
		var stored []byte
		if err := tx.QueryRowContext(ctx, `SELECT assistant FROM tenant_ai_settings WHERE tenant_id = $1`, tenantID.String()).Scan(&stored); err != nil {
			return false, fmt.Errorf("read assistant settings: %w", err)
		}
		now, err := decodeAssistant(stored)
		if err != nil {
			return false, err
		}
		if same, err := sameJSON(now.ToStored(), before.ToStored()); err != nil || !same {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tenant_ai_settings SET assistant = $2::jsonb WHERE tenant_id = $1`, tenantID.String(), raw); err != nil {
			return false, fmt.Errorf("save assistant settings: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE ai_assistant_conversations SET expires_at = updated_at + make_interval(days => $2)
			WHERE tenant_id = $1 AND expires_at > updated_at + make_interval(days => $2)`,
			tenantID.String(), next.RetentionDays); err != nil {
			return false, fmt.Errorf("apply assistant retention: %w", err)
		}
		return true, nil
	})
}

var _ assistant.SettingsRepository = (*TenantAISettingsRepository)(nil)
