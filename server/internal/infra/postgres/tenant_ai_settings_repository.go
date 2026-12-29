package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// TenantAISettingsRepository implements tenant.AISettingsRepository on the
// tenant_ai_settings table (one row per organization). Every query is scoped
// by tenant_id. The key column holds ciphertext only.
type TenantAISettingsRepository struct {
	db *DB
}

// NewTenantAISettingsRepository creates the repository.
func NewTenantAISettingsRepository(db *DB) *TenantAISettingsRepository {
	return &TenantAISettingsRepository{db: db}
}

var _ tenant.AISettingsRepository = (*TenantAISettingsRepository)(nil)

// aiPolicyJSON is the auto-triage policy. A missing key means "not set": the
// platform default applies.
type aiPolicyJSON struct {
	AutoTriageEnabled      *bool    `json:"auto_triage_enabled,omitempty"`
	AutoTriageSeverities   []string `json:"auto_triage_severities,omitempty"`
	AutoTriageDelaySeconds *int     `json:"auto_triage_delay_seconds,omitempty"`
	AutoTriageBy           string   `json:"auto_triage_by,omitempty"`
}

func sourceToMode(src string) tenant.AIMode {
	switch src {
	case "own":
		return tenant.AIModeBYOK
	case "off":
		return tenant.AIModeDisabled
	default:
		return tenant.AIModePlatform
	}
}

func modeToSource(m tenant.AIMode) string {
	switch m {
	case tenant.AIModeBYOK:
		return "own"
	case tenant.AIModeDisabled:
		return "off"
	default:
		return "platform"
	}
}

// Get returns the organization's settings, defaults for an organization
// without a row.
func (r *TenantAISettingsRepository) Get(ctx context.Context, tenantID shared.ID, defaults tenant.AISettings) (tenant.AISettings, error) {
	const q = `
		SELECT source, provider, base_url, model, key_enc, key_last4, key_updated_at, key_updated_by::text,
		       enabled_at, enabled_by, policy, max_parallel, sign_in, headers_enc, header_names, ca_pem, calls_per_minute, answer_seconds, updated_at, updated_by::text
		  FROM tenant_ai_settings WHERE tenant_id = $1`
	var (
		source, provider, baseURL, model, last4, enabledBy string
		keyEnc, keyBy, updBy                               sql.NullString
		keyAt, enabledAt                                   sql.NullTime
		updAt                                              time.Time
		policyRaw                                          []byte
		parallel, perMinute, answerSeconds                 sql.NullInt64
		signIn, caPEM                                      string
		headersEnc                                         sql.NullString
		headerNames                                        []string
	)
	err := r.db.QueryRowContext(ctx, q, tenantID.String()).Scan(&source, &provider, &baseURL, &model, &keyEnc, &last4,
		&keyAt, &keyBy, &enabledAt, &enabledBy, &policyRaw, &parallel, &signIn, &headersEnc, pq.Array(&headerNames), &caPEM, &perMinute, &answerSeconds, &updAt, &updBy)
	if errors.Is(err, sql.ErrNoRows) {
		return defaults, nil
	}
	if err != nil {
		return tenant.AISettings{}, fmt.Errorf("read AI settings: %w", err)
	}
	out := defaults
	out.Mode = sourceToMode(source)
	out.Provider, out.BaseURL, out.ModelOverride = tenant.LLMProvider(provider), baseURL, model
	out.APIKey, out.KeyLast4 = keyEnc.String, last4
	if keyAt.Valid {
		t := keyAt.Time.UTC()
		out.KeyUpdatedAt = &t
	}
	out.KeyUpdatedBy = keyBy.String
	if enabledAt.Valid {
		t := enabledAt.Time.UTC()
		out.EnabledAt = &t
	}
	out.EnabledBy = enabledBy
	out.MaxParallel, out.PerMinute, out.AnswerSeconds = int(parallel.Int64), int(perMinute.Int64), int(answerSeconds.Int64)
	out.SignIn, out.HeadersEnc, out.CAPEM = signIn, headersEnc.String, caPEM
	if len(headerNames) > 0 {
		out.HeaderNames = headerNames
	}
	u := updAt.UTC()
	out.UpdatedAt, out.UpdatedBy = &u, updBy.String
	var pol aiPolicyJSON
	if err := json.Unmarshal(policyRaw, &pol); err != nil {
		return tenant.AISettings{}, fmt.Errorf("decode AI policy: %w", err)
	}
	if pol.AutoTriageEnabled != nil {
		out.AutoTriageEnabled = *pol.AutoTriageEnabled
	}
	if pol.AutoTriageSeverities != nil {
		out.AutoTriageSeverities = pol.AutoTriageSeverities
	}
	if pol.AutoTriageDelaySeconds != nil {
		out.AutoTriageDelaySeconds = *pol.AutoTriageDelaySeconds
	}
	out.AutoTriageBy = pol.AutoTriageBy
	return out, nil
}

// aiOtherConnection is true when Save's values send AI requests somewhere else than
// the stored row: another source or, for an own provider, another provider, address
// or model.
const aiOtherConnection = `(source <> $2 OR ($2 = 'own' AND (provider, base_url, model) IS DISTINCT FROM ($3, $4, $5)))`

// Save writes the source, own provider, key and consent. The policy column
// is left as it is; a permission to send real data ends when the source, the
// provider, the address, the sign-in, the authority, the extra headers or the model changes, and restricted
// data falls back to internal at another source, provider, address or model. expected is the updated_at the caller read (nil: it read
// no row); a row changed since then is not overwritten (shared.ErrConflict).
func (r *TenantAISettingsRepository) Save(ctx context.Context, tenantID shared.ID, s tenant.AISettings, expected *time.Time) error {
	var key sql.NullString
	if s.APIKey != "" {
		key = sql.NullString{String: s.APIKey, Valid: true}
	}
	headers := sql.NullString{String: s.HeadersEnc, Valid: s.HeadersEnc != ""}
	names := s.HeaderNames
	if names == nil {
		names = []string{} // the column is never NULL
	}
	var (
		res sql.Result
		err error
	)
	if expected == nil {
		const ins = `
		INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, key_enc, key_last4,
		                                key_updated_at, key_updated_by, enabled_at, enabled_by, updated_by, max_parallel,
		                                sign_in, calls_per_minute, answer_seconds, headers_enc, header_names, ca_pem)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, '')::uuid, $10, $11, NULLIF($12, '')::uuid, NULLIF($13, 0),
		        $14, NULLIF($15, 0), NULLIF($16, 0), $17, $18, $19)
		ON CONFLICT (tenant_id) DO NOTHING`
		res, err = r.db.ExecContext(ctx, ins, tenantID.String(), modeToSource(s.Mode), string(s.Provider), s.BaseURL, s.ModelOverride,
			key, s.KeyLast4, s.KeyUpdatedAt, s.KeyUpdatedBy, s.EnabledAt, s.EnabledBy, s.UpdatedBy, s.MaxParallel,
			s.SignIn, s.PerMinute, s.AnswerSeconds, headers, pq.Array(names), s.CAPEM)
	} else {
		const upd = `
		UPDATE tenant_ai_settings SET
		       source = $2, provider = $3, base_url = $4, model = $5, key_enc = $6, key_last4 = $7,
		       key_updated_at = $8, key_updated_by = NULLIF($9, '')::uuid, enabled_at = $10, enabled_by = $11,
		       updated_by = NULLIF($12, '')::uuid, updated_at = now(), max_parallel = NULLIF($14, 0),
		       sign_in = $15, calls_per_minute = NULLIF($16, 0), answer_seconds = NULLIF($17, 0),
		       headers_enc = $18, header_names = $19, ca_pem = $20,
		       -- Real data and evidence were allowed for one source, provider, address, sign-in,
		       -- authority, set of extra headers and model. A kept set keeps its ciphertext.
		       masking = CASE WHEN (source, provider, base_url, model, sign_in, headers_enc, ca_pem) IS DISTINCT FROM ($2, $3, $4, $5, $15, $18, $20)
		                      THEN masking - 'connections' - 'evidence' ELSE masking END,
		       -- Restricted data was chosen for one source, provider, address and model
		       -- (tenant.AITopLevel): at another one it is internal until chosen again.
		       assistant = CASE WHEN (` + aiOtherConnection + `) AND assistant->>'ceiling' = 'restricted'
		                        THEN (assistant || '{"ceiling":"internal"}') - 'restricted_for' ELSE assistant END,
		       use_cases = CASE WHEN ` + aiOtherConnection + `
		                        THEN (SELECT COALESCE(jsonb_object_agg(u.key, CASE WHEN u.value->>'ceiling' = 'restricted'
		                                     THEN (u.value || '{"ceiling":"internal"}') - 'restricted_for' ELSE u.value END), '{}'::jsonb)
		                                FROM jsonb_each(use_cases) u) ELSE use_cases END
		 WHERE tenant_id = $1 AND updated_at = $13`
		res, err = r.db.ExecContext(ctx, upd, tenantID.String(), modeToSource(s.Mode), string(s.Provider), s.BaseURL, s.ModelOverride,
			key, s.KeyLast4, s.KeyUpdatedAt, s.KeyUpdatedBy, s.EnabledAt, s.EnabledBy, s.UpdatedBy, expected.UTC(), s.MaxParallel,
			s.SignIn, s.PerMinute, s.AnswerSeconds, headers, pq.Array(names), s.CAPEM)
	}
	if err != nil {
		return fmt.Errorf("save AI settings: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: the AI settings changed while you were editing; reload and try again", shared.ErrConflict)
	}
	return nil
}

var _ tenant.AutoTriagePolicyRepository = (*TenantAISettingsRepository)(nil)

// SaveAutoTriagePolicy writes the automatic triage policy only, every key
// set (an explicit "off" then wins over a platform default). A missing
// settings row is created with the column defaults (AI stays off until an
// administrator consents); the row's updated_at is left alone, so a
// concurrent edit of the provider settings is not reported as a conflict.
func (r *TenantAISettingsRepository) SaveAutoTriagePolicy(ctx context.Context, tenantID shared.ID, p tenant.AutoTriagePolicy) error {
	sev := p.Severities
	if sev == nil {
		sev = []string{}
	}
	enabled, delay := p.Enabled, p.DelaySeconds
	raw, err := json.Marshal(aiPolicyJSON{AutoTriageEnabled: &enabled, AutoTriageSeverities: sev, AutoTriageDelaySeconds: &delay, AutoTriageBy: p.By})
	if err != nil {
		return fmt.Errorf("encode AI policy: %w", err)
	}
	const q = `
		INSERT INTO tenant_ai_settings (tenant_id, policy) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET policy = EXCLUDED.policy`
	if _, err := r.db.ExecContext(ctx, q, tenantID.String(), raw); err != nil {
		return fmt.Errorf("save AI policy: %w", err)
	}
	return nil
}

var _ tenant.AIMaskingRepository = (*TenantAISettingsRepository)(nil)

// GetMasking reads the organization's AI masking policy. No row or an empty
// policy is the default (every class masked).
func (r *TenantAISettingsRepository) GetMasking(ctx context.Context, tenantID shared.ID) (tenant.AIMaskingPolicy, error) {
	var raw []byte
	err := r.db.QueryRowContext(ctx, `SELECT masking FROM tenant_ai_settings WHERE tenant_id = $1`, tenantID.String()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return tenant.AIMaskingPolicy{}, nil
	}
	if err != nil {
		return tenant.AIMaskingPolicy{}, fmt.Errorf("read AI masking policy: %w", err)
	}
	var p tenant.AIMaskingPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return tenant.AIMaskingPolicy{}, fmt.Errorf("decode AI masking policy: %w", err)
	}
	return p, nil
}

// SaveMasking writes the masked classes and terms only; a permission to send
// real data stays as it is. A missing settings row is
// created with the column defaults (AI stays off until an administrator
// consents); the row's updated_at is left alone, so a concurrent edit of the
// provider settings is not reported as a conflict.
func (r *TenantAISettingsRepository) SaveMasking(ctx context.Context, tenantID shared.ID, p tenant.AIMaskingPolicy) error {
	// Kept as stored; AllowRealData, SetRealSecrets and AllowEvidence write them.
	p.Connections, p.Evidence = nil, nil
	raw, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode AI masking policy: %w", err)
	}
	const q = `
		INSERT INTO tenant_ai_settings (tenant_id, masking) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET masking = EXCLUDED.masking ||
			jsonb_strip_nulls(jsonb_build_object('connections', tenant_ai_settings.masking->'connections',
				'evidence', tenant_ai_settings.masking->'evidence'))`
	if _, err := r.db.ExecContext(ctx, q, tenantID.String(), raw); err != nil {
		return fmt.Errorf("save AI masking policy: %w", err)
	}
	return nil
}

var _ tenant.AIRealDataRepository = (*TenantAISettingsRepository)(nil)

// AllowRealData writes the permission of the connection in use. The update
// holds only while the settings are the ones that were read (updated_at) and
// the organization uses exactly the provider, address and model the
// permission names (its own), or the platform's model (for the mark it names,
// which counts only while it is in force). A change made after the person
// confirmed, also of the sign-in, the extra headers or the authority, is never
// covered by it. The choice about secret values is taken
// from the row at the moment of the write, so one that was just turned off is
// not brought back.
func (r *TenantAISettingsRepository) AllowRealData(ctx context.Context, tenantID shared.ID, g tenant.AIRealDataGrant, read *time.Time) error {
	id := tenant.AIConnectionOwn
	if g.Mark != "" {
		id = tenant.AIConnectionPlatform
	}
	g.Secrets = false
	raw, err := json.Marshal(g)
	if err != nil {
		return fmt.Errorf("encode AI real data permission: %w", err)
	}
	const q = `
		UPDATE tenant_ai_settings SET masking = masking || jsonb_build_object('connections', jsonb_build_object($2::text,
			$3::jsonb || CASE WHEN masking#>ARRAY['connections', $2::text] @> ($3::jsonb - 'updated_at' - 'updated_by' || '{"secrets":true}'::jsonb)
				THEN '{"secrets":true}'::jsonb ELSE '{}'::jsonb END))
		 WHERE tenant_id = $1 AND updated_at = $7 AND source = $2::text AND ($2::text = 'platform' OR (provider = $4 AND base_url = $5 AND model = $6))`
	res, err := r.db.ExecContext(ctx, q, tenantID.String(), string(id), raw, string(g.Provider), g.BaseURL, g.Model, utc(read))
	if err != nil {
		return fmt.Errorf("save AI real data permission: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return tenant.ErrAIConnectionChanged
	}
	return nil
}

// SetRealSecrets changes the choice about secret values inside a permission
// that is stored for exactly this connection, and nothing else. Turning it on
// also needs that connection to be in use, in the settings that were read
// (updated_at): the permission can have been given again for others since.
func (r *TenantAISettingsRepository) SetRealSecrets(ctx context.Context, tenantID shared.ID, c tenant.AIConnection, on bool, read *time.Time) (bool, error) {
	const q = `
		UPDATE tenant_ai_settings SET masking = jsonb_set(masking, ARRAY['connections', $2::text, 'secrets'], to_jsonb($6::boolean))
		 WHERE tenant_id = $1 AND masking#>ARRAY['connections', $2::text] IS NOT NULL
		   AND COALESCE(masking#>>ARRAY['connections', $2::text, 'provider'], '') = $3
		   AND COALESCE(masking#>>ARRAY['connections', $2::text, 'base_url'], '') = $4
		   AND COALESCE(masking#>>ARRAY['connections', $2::text, 'model'], '') IN ('', $7)
		   AND COALESCE(masking#>>ARRAY['connections', $2::text, 'mark'], '') = $5
		   AND (NOT $6::boolean OR (updated_at = $8 AND source = $2::text AND ($2::text = 'platform' OR (provider = $3 AND base_url = $4 AND model = $7))))`
	res, err := r.db.ExecContext(ctx, q, tenantID.String(), string(c.ID), string(c.Provider), c.BaseURL, c.Mark, on, c.Model, utc(read))
	if err != nil {
		return false, fmt.Errorf("save AI real data permission: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// utc is t for a comparison with a timestamp column; nil matches no row.
func utc(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

// StopRealData removes the permission.
func (r *TenantAISettingsRepository) StopRealData(ctx context.Context, tenantID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE tenant_ai_settings SET masking = masking - 'connections' WHERE tenant_id = $1`,
		tenantID.String()); err != nil {
		return fmt.Errorf("remove AI real data permission: %w", err)
	}
	return nil
}

var _ tenant.AIEvidenceRepository = (*TenantAISettingsRepository)(nil)

// AllowEvidence writes the permission of the connection in use, in one
// statement with the check that it still is the one the person confirmed.
func (r *TenantAISettingsRepository) AllowEvidence(ctx context.Context, tenantID shared.ID, id tenant.AIConnectionID, g tenant.AIEvidenceGrant, read *time.Time) error {
	raw, err := json.Marshal(g)
	if err != nil {
		return fmt.Errorf("encode AI evidence permission: %w", err)
	}
	const q = `
		UPDATE tenant_ai_settings
		   SET masking = masking || jsonb_build_object('evidence', jsonb_build_object($2::text, $3::jsonb))
		 WHERE tenant_id = $1 AND updated_at = $7 AND source = $2::text AND ($2::text = 'platform' OR (provider = $4 AND base_url = $5 AND model = $6))`
	res, err := r.db.ExecContext(ctx, q, tenantID.String(), string(id), raw, string(g.Provider), g.BaseURL, g.Model, utc(read))
	if err != nil {
		return fmt.Errorf("save AI evidence permission: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return tenant.ErrAIConnectionChanged
	}
	return nil
}

// StopEvidence removes the permission. What it returns is what this statement
// removed, also when it was given a moment before.
func (r *TenantAISettingsRepository) StopEvidence(ctx context.Context, tenantID shared.ID) (map[tenant.AIConnectionID]tenant.AIEvidenceGrant, error) {
	var raw []byte
	err := r.db.QueryRowContext(ctx, `
		WITH was AS (SELECT s.tenant_id, s.masking->'evidence' AS evidence FROM tenant_ai_settings s WHERE s.tenant_id = $1 FOR UPDATE)
		UPDATE tenant_ai_settings t SET masking = t.masking - 'evidence' FROM was WHERE t.tenant_id = $1 AND t.tenant_id = was.tenant_id
		RETURNING COALESCE(was.evidence, '{}'::jsonb)`, tenantID.String()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remove AI evidence permission: %w", err)
	}
	var out map[tenant.AIConnectionID]tenant.AIEvidenceGrant
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("read the removed AI evidence permission: %w", err)
	}
	return out, nil
}

var _ tenant.AITopLevelRepository = (*TenantAISettingsRepository)(nil)

// NameKeptTopLevels implements tenant.AITopLevelRepository (when the server starts;
// a system job across organizations).
func (r *TenantAISettingsRepository) NameKeptTopLevels(ctx context.Context, platform string) (int64, error) {
	// A kept choice that names no platform yet is given this one; one that names
	// another falls back to internal and keeps its stamp, so the page can say so.
	const q = `
		UPDATE tenant_ai_settings SET use_cases = (
			SELECT jsonb_object_agg(u.key, CASE
			         WHEN NOT u.value @> '{"ceiling":"restricted","restricted_for":{"kept":true}}' THEN u.value
			         WHEN NOT u.value->'restricted_for' ? 'platform' THEN jsonb_set(u.value, '{restricted_for,platform}', to_jsonb($1::text))
			         WHEN u.value->'restricted_for'->>'platform' <> $1::text THEN u.value || '{"ceiling":"internal"}'
			         ELSE u.value END)
			  FROM jsonb_each(use_cases) u)
		 WHERE EXISTS (SELECT 1 FROM jsonb_each(use_cases) u
		                WHERE u.value @> '{"ceiling":"restricted","restricted_for":{"kept":true}}'
		                  AND u.value->'restricted_for'->>'platform' IS DISTINCT FROM $1::text)`
	res, err := r.db.ExecContext(ctx, q, platform)
	if err != nil {
		return 0, fmt.Errorf("name kept AI data choices: %w", err)
	}
	return res.RowsAffected()
}
