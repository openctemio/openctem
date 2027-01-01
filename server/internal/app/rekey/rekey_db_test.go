package rekey

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
	"github.com/openctemio/openctem/server/pkg/domain/secretstore"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func randomHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// freshDB creates a private database migrated to head, so the run (which
// touches every row of the registered tables, and sweeps the whole schema)
// never sees rows other packages' DB tests write concurrently. Skipped
// unless DATABASE_URL is set and the role may create databases.
func freshDB(t *testing.T) *sql.DB {
	t.Helper()
	return testdb.PrivateDatabase(t, "rekey", filepath.Join("..", "..", "..", "migrations"))
}

// seedAll writes a value under key into every registered location and
// returns the plaintexts by location name.
func seedAll(t *testing.T, db *sql.DB, key string) map[string]string {
	t.Helper()
	c, err := crypto.NewCipherFromKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	enc := func(p string) string {
		v, err := c.EncryptString(p)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q[:min(len(q), 60)], err)
		}
	}
	plain := map[string]string{}
	put := func(loc, p string) string { plain[loc] = p; return enc(p) }

	tenantID := "11111111-1111-7111-8111-111111111111"
	userID := "22222222-2222-7222-8222-222222222222"
	adminID := "33333333-3333-7333-8333-333333333333"
	intgID := "44444444-4444-7444-8444-444444444444"

	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'rekey', 'rekey')`, tenantID)
	exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, key_enc, headers_enc) VALUES ($1, 'own', 'openai', $2, $3)`,
		tenantID, put("tenant_ai_settings.key_enc", "sk-llm-key"), put("tenant_ai_settings.headers_enc", `{"x-gateway-key":"gw"}`))
	exec(`INSERT INTO tool_source_keys (tenant_id, source, key_enc) VALUES ($1, 'shodan', $2)`,
		tenantID, put("tool_source_keys.key_enc", "shodan-source-key"))
	exec(`INSERT INTO edge_links (tenant_id, name, link_id, mailbox, sign_seed_enc, decrypt_key_enc)
		VALUES ($1, 'edge', decode('00112233445566778899aabbccddeeff', 'hex'), 'bucket-a', $2, $3)`,
		tenantID, put("edge_links.sign_seed_enc", "edge-sign-seed"), put("edge_links.decrypt_key_enc", "edge-decrypt-key"))
	exec(`WITH s AS (INSERT INTO ai_knowledge_sources (tenant_id, name) VALUES ($1, 'rekey') RETURNING id)
		INSERT INTO ai_knowledge_drafts (tenant_id, lineage_id, source_id, title, content_enc, bytes, authors)
		SELECT $1, gen_random_uuid(), s.id, 'draft', $2, 5, '{}' FROM s`,
		tenantID, put("ai_knowledge_drafts.content_enc", "unsent"))
	exec(`INSERT INTO ai_mask_maps (tenant_id, run_id, key_enc, map_enc, expires_at) VALUES ($1, gen_random_uuid(), $2, $3, now() + interval '1 day')`,
		tenantID, put("ai_mask_maps.key_enc", "bWFzay1rZXk="), put("ai_mask_maps.map_enc", `{"tokens":{"HOST_ABC2DE":"db01"}}`))
	exec(`INSERT INTO users (id, email) VALUES ($1, 'rekey@example.com')`, userID)
	exec(`INSERT INTO admin_users (id, email, name) VALUES ($1, 'admin@example.com', 'Admin')`, adminID)

	exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, credentials_encrypted, metadata)
		VALUES ($1, $2, 'jira', 'ticketing', 'jira', $3, jsonb_build_object('webhook_secret_encrypted', $4::text,
			'signing_secret_encrypted', $5::text, 'signing_secret_previous_encrypted', $6::text))`,
		intgID, tenantID, put("integrations.credentials_encrypted", `{"token":"jira"}`),
		put("integrations.metadata.webhook_secret_encrypted", "jira-hook-secret"),
		put("integrations.metadata.signing_secret_encrypted", "whsec_current"),
		put("integrations.metadata.signing_secret_previous_encrypted", "whsec_previous"))
	exec(`INSERT INTO integration_scm_extensions (integration_id, webhook_secret_encrypted) VALUES ($1, convert_to($2, 'UTF8'))`,
		intgID, put("integration_scm_extensions.webhook_secret_encrypted", "scm-hook-secret"))
	exec(`INSERT INTO tenant_identity_providers (tenant_id, provider, display_name, client_id, client_secret_encrypted)
		VALUES ($1, 'okta', 'Okta', 'cid', $2)`, tenantID, put("tenant_identity_providers.client_secret_encrypted", "org-sso-secret"))
	exec(`INSERT INTO tenant_sso_drafts (tenant_id, provider, client_id, client_secret_encrypted)
		VALUES ($1, 'google_workspace', 'cid', $2)`, tenantID, put("tenant_sso_drafts.client_secret_encrypted", "draft-sso-secret"))
	exec(`INSERT INTO platform_identity_provider (display_name, issuer, client_id, client_secret_encrypted, redirect_uri,
		authorization_endpoint, token_endpoint, jwks_uri) VALUES ('IdP', 'https://idp', 'cid', $1, 'https://r', 'https://a', 'https://t', 'https://j')`,
		put("platform_identity_provider.client_secret_encrypted", "platform-idp-secret"))
	exec(`INSERT INTO admin_idp_login_states (state_hash, nonce, code_verifier_encrypted, expires_at) VALUES ('sh', 'n', $1, NOW() + interval '5 minutes')`,
		put("admin_idp_login_states.code_verifier_encrypted", "pkce-verifier"))
	exec(`INSERT INTO admin_credentials (admin_id, mfa_secret_encrypted) VALUES ($1, $2)`,
		adminID, put("admin_credentials.mfa_secret_encrypted", "ADMINTOTPSECRET"))
	exec(`INSERT INTO user_mfa (user_id, secret_encrypted, pending_secret_encrypted) VALUES ($1, $2, $3)`,
		userID, put("user_mfa.secret_encrypted", "USERTOTPSECRET"), put("user_mfa.pending_secret_encrypted", "PENDINGTOTP"))
	exec(`INSERT INTO settings (tenant_id, key, value_json) VALUES ($1, 'storage_config',
		jsonb_build_object('provider', 's3', 'access_key', $2::text, 'secret_key', $3::text))`,
		tenantID, put("settings.value_json.access_key", "AKIASTORAGE"), put("settings.value_json.secret_key", "storage-secret"))
	exec(`INSERT INTO platform_settings (key, value) VALUES ('email.smtp',
		jsonb_build_object('enabled', true, 'host', 'smtp.example.com', 'password_encrypted', $1::text))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		put("platform_settings.value.password_encrypted", "smtp-pass"))
	// The console's platform AI provider key.
	exec(`INSERT INTO platform_settings (key, value) VALUES ('ai.platform',
		jsonb_build_object('enabled', true, 'provider', 'openai_compatible', 'key_encrypted', $1::text, 'headers_encrypted', $2::text))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		put("platform_settings.value.key_encrypted", "platform-llm-key"),
		put("platform_settings.value.headers_encrypted", `{"x-gateway-key":"platform-gw"}`))
	// The console's CAPTCHA secret and alert webhook address and secret.
	exec(`INSERT INTO platform_settings (key, value) VALUES ('captcha.turnstile',
		jsonb_build_object('site_key', '0x4AAAAAAAexample', 'secret_encrypted', $1::text))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		put("platform_settings.value.secret_encrypted@captcha.turnstile", "captcha-secret"))
	exec(`INSERT INTO platform_settings (key, value) VALUES ('alerts.webhook',
		jsonb_build_object('enabled', true, 'url_encrypted', $1::text, 'secret_encrypted', $2::text))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		put("platform_settings.value.url_encrypted@alerts.webhook", "https://hooks.example.com/x"),
		put("platform_settings.value.secret_encrypted@alerts.webhook", "alert-signing-secret"))

	// The console's outbound proxies: every password in one encrypted map.
	exec(`INSERT INTO platform_settings (key, value) VALUES ('network.outbound',
		jsonb_build_object('mode', 'console', 'credentials_encrypted', $1::text))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		put("platform_settings.value.credentials_encrypted@network.outbound", `{"main":"proxy-password"}`))

	// The console's social login client secrets.
	exec(`INSERT INTO platform_settings (key, value) VALUES ('auth.social_login',
		jsonb_build_object('google', jsonb_build_object('enabled', true, 'client_id', 'g', 'secret_encrypted', $1::text),
			'github', jsonb_build_object('secret_encrypted', $2::text),
			'microsoft', jsonb_build_object('secret_encrypted', $3::text)))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		put("platform_settings.value.google.secret_encrypted", "social-google"),
		put("platform_settings.value.github.secret_encrypted", "social-github"),
		put("platform_settings.value.microsoft.secret_encrypted", "social-microsoft"))

	// A finding evidence secret (bound plaintext, as the evidence service seals it).
	assetID, findingID, evidenceID := "55555555-5555-7555-8555-555555555555", "66666666-6666-7666-8666-666666666666", "77777777-7777-7777-8777-777777777777"
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'rekey.example.com', 'domain', 'active')`, assetID, tenantID)
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'dast', 'nuclei', 'r', 'm', 'high', $1::text, 'confirmed')`, findingID, tenantID, assetID)
	exec(`INSERT INTO finding_evidence (id, tenant_id, finding_id, origin, kind, content, content_sha256)
		VALUES ($1, $2, $3, 'detection', 'http_exchange', '{}', 'sha256:x')`, evidenceID, tenantID, findingID)
	exec(`INSERT INTO finding_evidence_secrets (tenant_id, evidence_id, placeholder, secret_kind, ciphertext, expires_at)
		VALUES ($1, $2, '«secret:token#1»', 'token', $3, NOW() + interval '1 day')`, tenantID, evidenceID,
		put("finding_evidence_secrets.ciphertext", "evidence:v1|t|e|p|bearer-token"))

	// A pentest campaign test credential.
	campaignID := "88888888-8888-7888-8888-888888888888"
	exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'rekey')`, campaignID, tenantID)
	exec(`INSERT INTO pentest_campaign_secrets (id, tenant_id, campaign_id, label, kind, ciphertext)
		VALUES ('99999999-9999-7999-8999-999999999999', $1, $2, 'admin', 'password', $3)`, tenantID, campaignID,
		put("pentest_campaign_secrets.ciphertext", "test-account-password"))

	// A GitLab group access token for CI statuses (RFC-077).
	exec(`INSERT INTO scm_gitlab_connections (id, tenant_id, host, group_path, group_id, token_encrypted)
		VALUES ('88888888-8888-7888-8888-888888888888', $1, 'gitlab.example.com', 'acme', 1, $2)`, tenantID,
		put("scm_gitlab_connections.token_encrypted", "glpat-rekey"))

	// The credential of a rule source.
	exec(`INSERT INTO content_sources (scope, tenant_id, slug, rule_namespace, name, kind, origin, url, ref, credential_encrypted, credential_updated_at)
		VALUES ('tenant', $1, 'rules', 'rekey/rules', 'rules', 'semgrep-rules', 'git', 'https://git.example.com/rules', 'main', $2, NOW())`, tenantID,
		put("content_sources.credential_encrypted", `{"token":"rules-pass"}`))
	// The client secret of an identity provider that waits for an owner's yes.
	exec(`INSERT INTO sso_pending_changes (id, tenant_id, kind, secret_encrypted, expires_at)
		VALUES (gen_random_uuid(), $1, 'idp_create', $2, NOW() + interval '1 day')`, tenantID,
		put("sso_pending_changes.secret_encrypted", "pending-idp-secret"))
	// The sign-in of a scan proxy.
	exec(`INSERT INTO proxy_pools (id, tenant_id, name) VALUES ('aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa', $1, 'pool')`, tenantID)
	exec(`INSERT INTO proxy_endpoints (tenant_id, pool_id, scheme, host, port, credentials_encrypted, credentials_updated_at)
		VALUES ($1, 'aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa', 'http', 'proxy.example.com', 8080, $2, NOW())`, tenantID,
		put("proxy_endpoints.credentials_encrypted", `{"u":"scan","p":"proxy-pass"}`))
	// The API token of a bug bounty program.
	exec(`INSERT INTO bounty_programs (tenant_id, name, program_url, terms_sha256, scope_source, sync_token_encrypted)
		VALUES ($1, 'program', 'https://bounty.example.com', repeat('a', 64), 'program_api', $2)`, tenantID,
		put("bounty_programs.sync_token_encrypted", "bounty-api-token"))
	// An invitation e-mail that waits to be sent, and a job that holds no secret.
	exec(`INSERT INTO durable_jobs (tenant_id, kind, subject_id, payload) VALUES ($1, 'invitation_email', gen_random_uuid(), $2),
		($1, 'jira_status_sync', gen_random_uuid(), 'plain')`, tenantID,
		put("durable_jobs.payload@invitation_email", `{"token":"invitation-link"}`))

	// Leaked credential, sealed by the production protector.
	details := map[string]any{credential.DetailSecretValue: "hunter2-leaked", "credential_type": "password"}
	if err := credential.NewSecretProtector(c, []byte(key)).Seal(shared.MustIDFromString(tenantID), details, true); err != nil {
		t.Fatal(err)
	}
	if _, err := credential.NewSecretProtector(c, []byte(key)).SealExtra(shared.MustIDFromString(tenantID), details, map[string]any{"pass": "extra-leaked"}, true); err != nil {
		t.Fatal(err)
	}
	plain["exposure_events.details.secret_value_enc"] = "hunter2-leaked"
	plain["exposure_events.details.extra_enc"] = `{"pass":"extra-leaked"}`
	raw, _ := json.Marshal(details)
	exec(`INSERT INTO exposure_events (tenant_id, event_type, title, fingerprint, source, details)
		VALUES ($1, 'credential_leaked', 'leak', 'fp-rekey', 'test', $2)`, tenantID, raw)

	// Secret store row, sealed by the production secret-store encryptor.
	store, err := secretstore.NewEncryptor(secretstore.KeyFromConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := store.Encrypt([]byte(`{"password":"git-pass"}`))
	if err != nil {
		t.Fatal(err)
	}
	plain["credentials.encrypted_data"] = `{"password":"git-pass"}`
	exec(`INSERT INTO credentials (tenant_id, name, credential_type, encrypted_data) VALUES ($1, 'git', 'basic_auth', $2)`, tenantID, sealed)

	content := []byte("id: rekey-template\n")
	plain["scanner_templates.signature_hash"] = string(content)
	exec(`INSERT INTO scanner_templates (tenant_id, name, template_type, content, content_hash, signature_hash)
		VALUES ($1, 'tmpl', 'nuclei', $2, $3, $4)`, tenantID, content, scannertemplate.ComputeHash(content),
		scannertemplate.ComputeSignature(content, key))
	return plain
}

// readAll returns the stored value of every location (decrypted with key),
// plus whether the derived hashes match key.
func readAll(t *testing.T, db *sql.DB, key string) map[string]string {
	t.Helper()
	c, _ := crypto.NewCipherFromKey(key, "")
	dec := func(v string) string {
		p, err := c.DecryptString(strings.TrimPrefix(v, "enc:v1:"))
		if err != nil {
			return "<unreadable>"
		}
		return p
	}
	one := func(q string) string {
		t.Helper()
		var v sql.NullString
		if err := db.QueryRowContext(context.Background(), q).Scan(&v); err != nil {
			t.Fatalf("read %q: %v", q, err)
		}
		return v.String
	}
	out := map[string]string{}
	for loc, q := range map[string]string{
		"tenant_ai_settings.key_enc":                                     `SELECT key_enc FROM tenant_ai_settings`,
		"tenant_ai_settings.headers_enc":                                 `SELECT headers_enc FROM tenant_ai_settings`,
		"tool_source_keys.key_enc":                                       `SELECT key_enc FROM tool_source_keys`,
		"edge_links.sign_seed_enc":                                       `SELECT sign_seed_enc FROM edge_links`,
		"edge_links.decrypt_key_enc":                                     `SELECT decrypt_key_enc FROM edge_links`,
		"ai_knowledge_drafts.content_enc":                                `SELECT content_enc FROM ai_knowledge_drafts`,
		"ai_mask_maps.key_enc":                                           `SELECT key_enc FROM ai_mask_maps`,
		"ai_mask_maps.map_enc":                                           `SELECT map_enc FROM ai_mask_maps`,
		"integrations.credentials_encrypted":                             `SELECT credentials_encrypted FROM integrations`,
		"integrations.metadata.webhook_secret_encrypted":                 `SELECT metadata->>'webhook_secret_encrypted' FROM integrations`,
		"integrations.metadata.signing_secret_encrypted":                 `SELECT metadata->>'signing_secret_encrypted' FROM integrations`,
		"integrations.metadata.signing_secret_previous_encrypted":        `SELECT metadata->>'signing_secret_previous_encrypted' FROM integrations`,
		"integration_scm_extensions.webhook_secret_encrypted":            `SELECT convert_from(webhook_secret_encrypted, 'UTF8') FROM integration_scm_extensions`,
		"tenant_identity_providers.client_secret_encrypted":              `SELECT client_secret_encrypted FROM tenant_identity_providers`,
		"tenant_sso_drafts.client_secret_encrypted":                      `SELECT client_secret_encrypted FROM tenant_sso_drafts`,
		"platform_identity_provider.client_secret_encrypted":             `SELECT client_secret_encrypted FROM platform_identity_provider`,
		"admin_idp_login_states.code_verifier_encrypted":                 `SELECT code_verifier_encrypted FROM admin_idp_login_states`,
		"admin_credentials.mfa_secret_encrypted":                         `SELECT mfa_secret_encrypted FROM admin_credentials`,
		"user_mfa.secret_encrypted":                                      `SELECT secret_encrypted FROM user_mfa`,
		"user_mfa.pending_secret_encrypted":                              `SELECT pending_secret_encrypted FROM user_mfa`,
		"finding_evidence_secrets.ciphertext":                            `SELECT ciphertext FROM finding_evidence_secrets`,
		"pentest_campaign_secrets.ciphertext":                            `SELECT ciphertext FROM pentest_campaign_secrets`,
		"scm_gitlab_connections.token_encrypted":                         `SELECT token_encrypted FROM scm_gitlab_connections`,
		"settings.value_json.access_key":                                 `SELECT value_json->>'access_key' FROM settings WHERE key = 'storage_config'`,
		"settings.value_json.secret_key":                                 `SELECT value_json->>'secret_key' FROM settings WHERE key = 'storage_config'`,
		"platform_settings.value.password_encrypted":                     `SELECT value->>'password_encrypted' FROM platform_settings WHERE key = 'email.smtp'`,
		"platform_settings.value.key_encrypted":                          `SELECT value->>'key_encrypted' FROM platform_settings WHERE key = 'ai.platform'`,
		"platform_settings.value.headers_encrypted":                      `SELECT value->>'headers_encrypted' FROM platform_settings WHERE key = 'ai.platform'`,
		"platform_settings.value.secret_encrypted@captcha.turnstile":     `SELECT value->>'secret_encrypted' FROM platform_settings WHERE key = 'captcha.turnstile'`,
		"platform_settings.value.url_encrypted@alerts.webhook":           `SELECT value->>'url_encrypted' FROM platform_settings WHERE key = 'alerts.webhook'`,
		"platform_settings.value.secret_encrypted@alerts.webhook":        `SELECT value->>'secret_encrypted' FROM platform_settings WHERE key = 'alerts.webhook'`,
		"platform_settings.value.credentials_encrypted@network.outbound": `SELECT value->>'credentials_encrypted' FROM platform_settings WHERE key = 'network.outbound'`,
		"platform_settings.value.google.secret_encrypted":                `SELECT value->'google'->>'secret_encrypted' FROM platform_settings WHERE key = 'auth.social_login'`,
		"platform_settings.value.github.secret_encrypted":                `SELECT value->'github'->>'secret_encrypted' FROM platform_settings WHERE key = 'auth.social_login'`,
		"platform_settings.value.microsoft.secret_encrypted":             `SELECT value->'microsoft'->>'secret_encrypted' FROM platform_settings WHERE key = 'auth.social_login'`,
		"content_sources.credential_encrypted":                           `SELECT credential_encrypted FROM content_sources WHERE tenant_id IS NOT NULL`,
		"sso_pending_changes.secret_encrypted":                           `SELECT secret_encrypted FROM sso_pending_changes`,
		"proxy_endpoints.credentials_encrypted":                          `SELECT credentials_encrypted FROM proxy_endpoints`,
		"bounty_programs.sync_token_encrypted":                           `SELECT sync_token_encrypted FROM bounty_programs`,
		"durable_jobs.payload@invitation_email":                          `SELECT payload FROM durable_jobs WHERE kind = 'invitation_email'`,
		"exposure_events.details.secret_value_enc":                       `SELECT details->>'secret_value_enc' FROM exposure_events`,
		"exposure_events.details.extra_enc":                              `SELECT details->>'extra_enc' FROM exposure_events`,
	} {
		out[loc] = dec(one(q))
	}

	var fp, fpTenant string
	if err := db.QueryRowContext(context.Background(), `SELECT details->>'secret_fingerprint', tenant_id::text FROM exposure_events`).Scan(&fp, &fpTenant); err != nil {
		t.Fatal(err)
	}
	if fp != credential.NewSecretProtector(c, []byte(key)).Fingerprint(shared.MustIDFromString(fpTenant), out["exposure_events.details.secret_value_enc"]) {
		out["exposure_events.details.secret_fingerprint"] = "<stale>"
	}

	var data []byte
	if err := db.QueryRowContext(context.Background(), `SELECT encrypted_data FROM credentials`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	store, _ := secretstore.NewEncryptor(secretstore.KeyFromConfig(key))
	if p, err := store.Decrypt(data); err == nil {
		out["credentials.encrypted_data"] = string(p)
	} else {
		out["credentials.encrypted_data"] = "<unreadable>"
	}

	var content []byte
	var sig string
	if err := db.QueryRowContext(context.Background(), `SELECT content, signature_hash FROM scanner_templates`).Scan(&content, &sig); err != nil {
		t.Fatal(err)
	}
	if scannertemplate.VerifySignature(content, key, sig) {
		out["scanner_templates.signature_hash"] = string(content)
	} else {
		out["scanner_templates.signature_hash"] = "<unsigned>"
	}
	return out
}

func assertAll(t *testing.T, got, want map[string]string, label string) {
	t.Helper()
	for loc, w := range want {
		if got[loc] != w {
			t.Errorf("%s: %s = %q, want %q", label, loc, got[loc], w)
		}
	}
	if fp, ok := got["exposure_events.details.secret_fingerprint"]; ok {
		t.Errorf("%s: leaked-credential fingerprint is %s", label, fp)
	}
}

// Every registered location is populated under OLD. A dry run reports each
// one and leaves the database unchanged; -apply moves all of them to NEW in
// one go (fingerprint and template signature recomputed); a second run finds
// everything already under NEW and changes nothing.
func TestRekey_RoundTrip_DryRunApplyIdempotent(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	want := seedAll(t, db, oldKey)
	keys := Keys{Old: oldKey, New: newKey}

	rep, err := Run(ctx, db, keys, Options{Sweep: true})
	if err != nil {
		t.Fatalf("dry run: %v (failures %+v, unlisted %+v)", err, rep.Failures, rep.Unlisted)
	}
	if rep.Committed {
		t.Fatal("a dry run must not commit")
	}
	for _, c := range rep.Counts {
		if c.Absent || c.Rekeyed != 1 || c.Already != 0 || c.Failed != 0 {
			t.Errorf("dry run %s: %+v, want exactly one value re-encrypted", c.Location, c)
		}
	}
	if n, _, _ := rep.Total(); n != len(registry) {
		t.Errorf("dry run re-encrypted %d values, want %d (one per location)", n, len(registry))
	}
	assertAll(t, readAll(t, db, oldKey), want, "after dry run (still OLD)")

	rep, err = Run(ctx, db, keys, Options{Apply: true, Sweep: true})
	if err != nil || !rep.Committed {
		t.Fatalf("apply: committed=%v err=%v", rep != nil && rep.Committed, err)
	}
	assertAll(t, readAll(t, db, newKey), want, "after apply (NEW)")

	rep, err = Run(ctx, db, keys, Options{Apply: true, Sweep: true})
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if r, a, f := rep.Total(); r != 0 || a != len(registry) || f != 0 {
		t.Errorf("second apply: rekeyed=%d already=%d failed=%d, want 0/%d/0", r, a, f, len(registry))
	}
	assertAll(t, readAll(t, db, newKey), want, "after second apply")
}

// One value neither key opens fails the run and rolls everything back.
func TestRekey_PartialFailureRollsBack(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	want := seedAll(t, db, oldKey)

	stranger, _ := crypto.NewCipherFromKey(randomHexKey(t), "")
	bad, _ := stranger.EncryptString("not ours")
	// A second user whose TOTP secret neither key opens.
	if _, err := db.Exec(`INSERT INTO users (id, email) VALUES ('55555555-5555-7555-8555-555555555555', 'bad@example.com')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user_mfa (user_id, secret_encrypted) VALUES ('55555555-5555-7555-8555-555555555555', $1)`, bad); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true})
	if !errors.Is(err, ErrFailures) {
		t.Fatalf("expected ErrFailures, got %v", err)
	}
	if rep.Committed || len(rep.Failures) != 1 || rep.Failures[0].Location != "user_mfa.secret_encrypted" {
		t.Fatalf("expected one user_mfa failure and no commit, got committed=%v failures=%+v", rep.Committed, rep.Failures)
	}
	// Nothing moved, not even the locations processed before the failure.
	if _, err := db.Exec(`DELETE FROM user_mfa WHERE user_id = '55555555-5555-7555-8555-555555555555'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM users WHERE id = '55555555-5555-7555-8555-555555555555'`); err != nil {
		t.Fatal(err)
	}
	assertAll(t, readAll(t, db, oldKey), want, "after failed apply (still OLD)")
}

// OLD-key ciphertext in a column the registry does not know fails the run:
// a location added later cannot be silently left on the old key.
func TestRekey_SweepFindsUnlistedCiphertext(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	seedAll(t, db, oldKey)

	c, _ := crypto.NewCipherFromKey(oldKey, "")
	hidden, _ := c.EncryptString("somewhere new")
	if _, err := db.Exec(`UPDATE tenants SET description = $1 WHERE slug = 'rekey'`, hidden); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true})
	if !errors.Is(err, ErrFailures) || rep.Committed {
		t.Fatalf("expected ErrFailures without commit, got committed=%v err=%v", rep != nil && rep.Committed, err)
	}
	if len(rep.Unlisted) != 1 || rep.Unlisted[0].Location != "tenants.description" {
		t.Fatalf("expected tenants.description reported, got %+v", rep.Unlisted)
	}
}

func TestRekey_RefusesSameOrMissingKey(t *testing.T) {
	k := randomHexKey(t)
	for _, keys := range []Keys{{Old: k, New: k}, {Old: k}, {New: k}, {Old: "short", New: k}} {
		if _, err := Run(context.Background(), nil, keys, Options{}); err == nil {
			t.Errorf("Run(%+v) must refuse", Keys{OldFormat: keys.OldFormat})
		}
	}
}

// A value that cannot be AES-GCM output under any key (a 5-byte placeholder,
// as the live secret store holds) is reported and left alone, not counted as
// a failure: no key could ever open it, the server included.
func TestRekey_PlaceholderIsNotCiphertext(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	want := seedAll(t, db, oldKey)
	if _, err := db.Exec(`INSERT INTO credentials (tenant_id, name, credential_type, encrypted_data)
		SELECT id, 'placeholder', 'bearer_token', '\xdeadbeef0a'::bytea FROM tenants WHERE slug = 'rekey'`); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true})
	if err != nil || !rep.Committed {
		t.Fatalf("apply: committed=%v err=%v failures=%+v", rep != nil && rep.Committed, err, rep.Failures)
	}
	if len(rep.NotCipher) != 1 || rep.NotCipher[0].Location != "credentials.encrypted_data" {
		t.Fatalf("expected the placeholder listed as not ciphertext, got %+v", rep.NotCipher)
	}
	var raw []byte
	if err := db.QueryRowContext(context.Background(), `SELECT encrypted_data FROM credentials WHERE name = 'placeholder'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(raw) != "deadbeef0a" {
		t.Fatalf("placeholder changed: %x", raw)
	}
	if _, err := db.Exec(`DELETE FROM credentials WHERE name = 'placeholder'`); err != nil {
		t.Fatal(err)
	}
	assertAll(t, readAll(t, db, newKey), want, "after apply with a placeholder")
}

// An extension keeps its tables in its own schema (pkg/extension). Until a
// rekey seam lets it list its encrypted columns, a value it encrypted with
// the app key must stop the rotation (named, nothing committed), never be
// left unreadable under the new key; its other data passes.
func TestRekey_SweepCoversExtensionSchemas(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	oldKey, newKey := randomHexKey(t), randomHexKey(t)
	seedAll(t, db, oldKey)
	if _, err := db.ExecContext(ctx, `CREATE SCHEMA acme_ext; CREATE TABLE acme_ext.vault (id int PRIMARY KEY, secret text, note text)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO acme_ext.vault VALUES (1, NULL, 'plain text')`); err != nil {
		t.Fatal(err)
	}
	// Plain extension data does not block a rotation.
	if rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Sweep: true}); err != nil {
		t.Fatalf("plain extension data blocked the dry run: %v %+v", err, rep.Unlisted)
	}

	c, _ := crypto.NewCipherFromKey(oldKey, "")
	hidden, _ := c.EncryptString("extension secret")
	if _, err := db.ExecContext(ctx, `UPDATE acme_ext.vault SET secret = $1`, hidden); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(ctx, db, Keys{Old: oldKey, New: newKey}, Options{Apply: true, Sweep: true})
	if !errors.Is(err, ErrFailures) || rep.Committed {
		t.Fatalf("expected ErrFailures without commit, got committed=%v err=%v", rep != nil && rep.Committed, err)
	}
	if len(rep.Unlisted) != 1 || rep.Unlisted[0].Location != "acme_ext.vault.secret" {
		t.Fatalf("expected acme_ext.vault.secret reported, got %+v", rep.Unlisted)
	}
}

// A table the rekey role may not read cannot be proved free of OLD-key
// ciphertext, so it is reported and the run refused.
func TestRekey_SweepReportsUnreadableTables(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	role := "rekey_ro_" + strings.ToLower(randomHexKey(t)[:8])
	stmts := []string{
		`CREATE SCHEMA hidden`, `CREATE TABLE hidden.t (v text)`,
		`CREATE ROLE ` + role,
		`GRANT USAGE ON SCHEMA public TO ` + role,
		`GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA public TO ` + role,
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DROP OWNED BY `+role)
		_, _ = db.ExecContext(ctx, `DROP ROLE `+role)
	})
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `SET ROLE `+role); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	got, err := unreadableTables(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range got {
		if x == "hidden.t" {
			found = true
		}
		if strings.HasPrefix(x, "public.") {
			t.Errorf("readable core table reported: %s", x)
		}
	}
	if !found {
		t.Fatalf("hidden.t not reported: %v", got)
	}
}

// A column that is named as holding a value sealed with the application key
// is in the registry. A new one fails here, not on the day of a rotation.
func TestRegistryCoversEveryEncryptedColumn(t *testing.T) {
	db := freshDB(t)
	covered := map[string]bool{}
	for _, loc := range registry {
		if c, ok := loc.(textCol); ok {
			covered[c.table+"."+c.col] = true
		}
	}
	rows, err := db.QueryContext(context.Background(), `SELECT c.table_name || '.' || c.column_name
		FROM information_schema.columns c
		JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
		  AND c.data_type IN ('text', 'character varying', 'bytea')
		  AND c.column_name ~ '(_encrypted|_enc|^ciphertext)$'
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	found := 0
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			t.Fatal(err)
		}
		found++
		if !covered[col] {
			t.Errorf("%s holds an encrypted value but is not in the rekey registry: a rotation of the key is refused", col)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if found < 15 {
		t.Fatalf("found %d encrypted columns, expected at least 15: the search is broken", found)
	}
}
