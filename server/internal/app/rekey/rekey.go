// Package rekey re-encrypts every value the platform stores under
// APP_ENCRYPTION_KEY with a new key, in one transaction (cmd/rekey).
//
// What the key protects, enumerated from the code (every EncryptString /
// secretstore / keyed-HMAC call site):
//
//	AES-256-GCM, base64 text (pkg/crypto.Cipher, the server's Encryptor):
//	  integrations.credentials_encrypted              integration credentials
//	  integrations.metadata.webhook_secret_encrypted  Jira webhook secret
//	  integrations.metadata.signing_secret_encrypted, signing_secret_previous_encrypted
//	                                                  outbound webhook signing secrets
//	  integration_scm_extensions.webhook_secret_encrypted (bytea of the text)
//	  tenant_identity_providers.client_secret_encrypted  organization SSO
//	  tenant_sso_drafts.client_secret_encrypted       organization SSO being prepared
//	  platform_identity_provider.client_secret_encrypted platform admin IdP
//	  admin_idp_login_states.code_verifier_encrypted  in-flight admin IdP logins
//	  admin_credentials.mfa_secret_encrypted          admin console TOTP
//	  user_mfa.secret_encrypted, pending_secret_encrypted  user TOTP
//	  settings.value_json.access_key / secret_key     tenant file storage (key 'storage_config')
//	  content_sources.credential_encrypted            credential of a rule source
//	  sso_pending_changes.secret_encrypted            SSO client secret waiting for approval
//	  proxy_endpoints.credentials_encrypted           sign-in of a scan proxy
//	  bounty_programs.sync_token_encrypted            API token of a bug bounty program
//	  durable_jobs.payload (kind invitation_email)    invitation e-mail not sent yet
//	  tenant_ai_settings.key_enc                      organization's own AI provider key
//	  tenant_ai_settings.headers_enc                  extra headers of that provider
//	  ai_knowledge_drafts.content_enc                 unsent text of a knowledge file
//	  ai_mask_maps.key_enc, map_enc                   AI run masking key and placeholder map
//	  exposure_events.details.secret_value_enc        leaked-credential secret
//	  exposure_events.details.extra_enc               extra fields of a leaked credential
//	AES-256-GCM, raw bytes (pkg/domain/secretstore, key = hex-decoded key):
//	  credentials.encrypted_data                      secret store (template sources, ...)
//	Keyed hashes that are recomputed from the plaintext:
//	  exposure_events.details.secret_fingerprint      HMAC under a per-organization
//	                                                  key derived from the key
//	  scanner_templates.signature_hash                HMAC(key, content)
//
// Token hashes peppered with the key (oct_ API keys, SCIM tokens, sensor
// keys) are one-way and cannot be recomputed; the server keeps verifying
// them through APP_ENCRYPTION_KEY_PREVIOUS until those tokens are rotated.
//
// A value is re-encrypted when the OLD key opens it, skipped (and counted)
// when the NEW key already opens it, and otherwise reported as a failure; any
// failure rolls the whole transaction back. A sweep over every text, bytea
// and jsonb column also reports OLD-key ciphertext found anywhere this list
// does not cover, so a location added later cannot be silently left behind.
// The sweep covers every schema of the database, an extension's own schema
// included: an extension stores no app-key-encrypted value until a rekey
// seam lists its columns, and the sweep refuses the rotation if one does.
package rekey

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
	"github.com/openctemio/openctem/server/pkg/domain/secretstore"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Keys holds both keys in the APP_ENCRYPTION_KEY string form.
type Keys struct {
	Old, OldFormat string
	New, NewFormat string
}

// Options controls a run.
type Options struct {
	// Apply commits the transaction; otherwise it is rolled back (dry run).
	Apply bool
	// Sweep scans every text/bytea/jsonb column for OLD-key ciphertext the
	// registry does not cover.
	Sweep bool
	// SigningKeys are the server's APP_CONTENT_SIGNING_KEY and
	// APP_TEMPLATE_SIGNING_KEY ("" = unset, derived from the encryption key).
	SigningKeys SigningKeys
	// AcceptSensorRePair lets an apply go ahead although it changes signing
	// keys paired sensors hold (they must be paired again, or their template
	// keys updated, afterwards).
	AcceptSensorRePair bool
}

// Count is the outcome for one location.
type Count struct {
	Location string
	Rekeyed  int // opened with OLD, written under NEW
	Already  int // already under NEW, left as is
	Failed   int // opened by neither key
	// NotCipher counts values that cannot be AES-GCM output under any key
	// (not base64, or shorter than nonce + tag): placeholders or junk that
	// the server cannot read either. They are left as they are and listed.
	NotCipher int
	Absent    bool
}

// Failure names one value neither key opens.
type Failure struct {
	Location string
	Key      string // primary key of the row
	Reason   string
}

// Report is the result of a run.
type Report struct {
	Counts    []Count
	Failures  []Failure
	NotCipher []Failure // values that are not ciphertext at all (left unchanged)
	Unlisted  []Failure // sweep: OLD-key ciphertext outside the registry
	// Pinned says which keys sensors hold change with this rotation.
	Pinned    *PinnedReport
	Committed bool
}

// Total returns the number of values re-encrypted.
func (r *Report) Total() (rekeyed, already, failed int) {
	for _, c := range r.Counts {
		rekeyed += c.Rekeyed
		already += c.Already
		failed += c.Failed
	}
	return
}

const notCipherReason = "not ciphertext under any key (too short or not base64); left unchanged"

// ErrFailures is returned when a value could not be opened with either key,
// or the sweep found unlisted ciphertext; nothing is committed.
var ErrFailures = errors.New("rekey: values that neither key opens (nothing committed)")

type keyset struct {
	oldC, newC         *crypto.Cipher
	oldStore, newStore *secretstore.Encryptor
	oldRaw, newRaw     string
	newProtector       *credential.SecretProtector
}

func newKeyset(k Keys) (*keyset, error) {
	if k.Old == "" || k.New == "" {
		return nil, errors.New("rekey: both the old and the new key are required")
	}
	if k.Old == k.New {
		return nil, errors.New("rekey: the new key equals the old key")
	}
	oldC, err := crypto.NewCipherFromKey(k.Old, k.OldFormat)
	if err != nil {
		return nil, fmt.Errorf("rekey: old key: %w", err)
	}
	newC, err := crypto.NewCipherFromKey(k.New, k.NewFormat)
	if err != nil {
		return nil, fmt.Errorf("rekey: new key: %w", err)
	}
	ks := &keyset{oldC: oldC, newC: newC, oldRaw: k.Old, newRaw: k.New,
		newProtector: credential.NewSecretProtector(newC, []byte(k.New))}
	// The secret store derives its key separately (hex-decoded, else raw
	// bytes); a key that does not yield 32 bytes there leaves it unusable on
	// the server too, so the store is simply skipped.
	if s, err := secretstore.NewEncryptor(secretstore.KeyFromConfig(k.Old)); err == nil {
		ks.oldStore = s
	}
	if s, err := secretstore.NewEncryptor(secretstore.KeyFromConfig(k.New)); err == nil {
		ks.newStore = s
	}
	return ks, nil
}

// reseal re-encrypts a base64 Cipher value: (new value, outcome).
func (ks *keyset) reseal(v string) (string, outcome) {
	if !isCipherText(v) {
		return "", notCipher
	}
	if p, err := ks.oldC.DecryptString(v); err == nil {
		out, err := ks.newC.EncryptString(p)
		if err != nil {
			return "", failed
		}
		return out, rekeyed
	}
	if _, err := ks.newC.DecryptString(v); err == nil {
		return v, already
	}
	return "", failed
}

type outcome int

const (
	failed outcome = iota
	rekeyed
	already
	notCipher
)

// isCipherText reports whether v can be base64 AES-GCM output at all.
func isCipherText(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	return err == nil && len(raw) >= minCipherBytes
}

// Run re-encrypts every registered location inside one transaction.
func Run(ctx context.Context, db *sql.DB, k Keys, opt Options) (*Report, error) {
	ks, err := newKeyset(k)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, fmt.Errorf("rekey: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rep := &Report{}
	rep.Pinned, err = checkPinned(ctx, tx, k, opt.SigningKeys)
	if err != nil {
		return nil, fmt.Errorf("rekey: %w", err)
	}
	if opt.Apply && !opt.AcceptSensorRePair && len(rep.Pinned.Blocking()) > 0 {
		return rep, ErrSensorKeysChange
	}
	for _, loc := range registry {
		c, fails, err := loc.run(ctx, tx, ks)
		if err != nil {
			return nil, fmt.Errorf("rekey: %s: %w", loc.name(), err)
		}
		rep.Counts = append(rep.Counts, c)
		for _, f := range fails {
			if f.Reason == notCipherReason {
				rep.NotCipher = append(rep.NotCipher, f)
			} else {
				rep.Failures = append(rep.Failures, f)
			}
		}
	}
	if opt.Sweep {
		unlisted, err := sweep(ctx, tx, ks)
		if err != nil {
			return nil, fmt.Errorf("rekey: sweep: %w", err)
		}
		rep.Unlisted = unlisted
	}
	if len(rep.Failures) > 0 || len(rep.Unlisted) > 0 {
		return rep, ErrFailures
	}
	if !opt.Apply {
		return rep, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("rekey: commit: %w", err)
	}
	rep.Committed = true
	return rep, nil
}

// location is one place a key-protected value lives.
type location interface {
	name() string
	run(ctx context.Context, tx *sql.Tx, ks *keyset) (Count, []Failure, error)
}

var registry = []location{
	textCol{table: "integrations", pk: "id", col: "credentials_encrypted"},
	jsonField{table: "integrations", pk: "id", col: "metadata", path: []string{"webhook_secret_encrypted"}},
	jsonField{table: "integrations", pk: "id", col: "metadata", path: []string{"signing_secret_encrypted"}},
	jsonField{table: "integrations", pk: "id", col: "metadata", path: []string{"signing_secret_previous_encrypted"}},
	textCol{table: "integration_scm_extensions", pk: "integration_id", col: "webhook_secret_encrypted", bytea: true},
	textCol{table: "tenant_identity_providers", pk: "id", col: "client_secret_encrypted"},
	textCol{table: "tenant_sso_drafts", pk: "id", col: "client_secret_encrypted"},
	textCol{table: "platform_identity_provider", pk: "id", col: "client_secret_encrypted"},
	textCol{table: "admin_idp_login_states", pk: "state_hash", col: "code_verifier_encrypted"},
	textCol{table: "admin_credentials", pk: "admin_id", col: "mfa_secret_encrypted"},
	textCol{table: "user_mfa", pk: "user_id", col: "secret_encrypted"},
	textCol{table: "user_mfa", pk: "user_id", col: "pending_secret_encrypted"},
	textCol{table: "finding_evidence_secrets", pk: "id", col: "ciphertext"},
	textCol{table: "pentest_campaign_secrets", pk: "id", col: "ciphertext"},
	textCol{table: "scm_gitlab_connections", pk: "id", col: "token_encrypted"},
	jsonField{table: "settings", pk: "id", col: "value_json", path: []string{"access_key"}, where: "key = 'storage_config'"},
	jsonField{table: "settings", pk: "id", col: "value_json", path: []string{"secret_key"}, where: "key = 'storage_config'"},
	textCol{table: "content_sources", pk: "id", col: "credential_encrypted"},
	textCol{table: "sso_pending_changes", pk: "id", col: "secret_encrypted"},
	textCol{table: "proxy_endpoints", pk: "id", col: "credentials_encrypted"},
	textCol{table: "bounty_programs", pk: "id", col: "sync_token_encrypted"},
	textCol{table: "durable_jobs", pk: "id", col: "payload", where: "kind = 'invitation_email'", label: "invitation_email"},
	textCol{table: "tenant_ai_settings", pk: "tenant_id", col: "key_enc"},
	textCol{table: "tenant_ai_settings", pk: "tenant_id", col: "headers_enc"},
	textCol{table: "tool_source_keys", pk: "id", col: "key_enc"},
	textCol{table: "edge_links", pk: "id", col: "sign_seed_enc"},
	textCol{table: "edge_links", pk: "id", col: "decrypt_key_enc"},
	textCol{table: "ai_knowledge_drafts", pk: "lineage_id", col: "content_enc"},
	textCol{table: "ai_mask_maps", pk: "id", col: "key_enc"},
	textCol{table: "ai_mask_maps", pk: "id", col: "map_enc"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"password_encrypted"}, where: "key = 'email.smtp'"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"key_encrypted"}, where: "key = 'ai.platform'"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"headers_encrypted"}, where: "key = 'ai.platform'"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"google", "secret_encrypted"}, where: "key = 'auth.social_login'"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"github", "secret_encrypted"}, where: "key = 'auth.social_login'"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"microsoft", "secret_encrypted"}, where: "key = 'auth.social_login'"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"secret_encrypted"}, where: "key = 'captcha.turnstile'", label: "captcha.turnstile"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"url_encrypted"}, where: "key = 'alerts.webhook'", label: "alerts.webhook"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"credentials_encrypted"}, where: "key = 'network.outbound'", label: "network.outbound"},
	jsonField{table: "platform_settings", pk: "key", col: "value", path: []string{"secret_encrypted"}, where: "key = 'alerts.webhook'", label: "alerts.webhook"},
	leakedSecret{},
	jsonField{table: "exposure_events", pk: "id", col: "details", path: []string{"extra_enc"},
		where: "details->>'extra_enc_scheme' = '" + credential.SecretSchemeAESGCM + "'"},
	secretStore{},
	templateSignature{},
}

func columnExists(ctx context.Context, tx *sql.Tx, table, col string) (bool, error) {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`, table, col).Scan(&ok)
	return ok, err
}

// pgIdent quotes an identifier from the fixed registry (never user input).
func pgIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// keyed is one row: its primary key and the stored value.
type keyed struct {
	pk string
	v  []byte
}

// collect runs q (two columns: primary key as text, value) and returns the
// rows with the cursor closed, so updates can follow on the same transaction.
func collect(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]keyed, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []keyed
	for rows.Next() {
		var r keyed
		if err := rows.Scan(&r.pk, &r.v); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// tally records the outcome of one value.
func tally(cnt *Count, fails *[]Failure, loc, pk string, oc outcome) {
	switch oc {
	case rekeyed:
		cnt.Rekeyed++
	case already:
		cnt.Already++
	case notCipher:
		cnt.NotCipher++
		*fails = append(*fails, Failure{Location: loc, Key: pk, Reason: notCipherReason})
	default:
		cnt.Failed++
		*fails = append(*fails, Failure{Location: loc, Key: pk, Reason: "opened by neither key"})
	}
}

// textCol is a column holding base64 Cipher text (or bytea of that text).
type textCol struct {
	table, pk, col string
	bytea          bool
	where          string // extra fixed predicate from the registry
	label          string // says which rows of the column are meant
}

func (c textCol) name() string {
	if c.label != "" {
		return c.table + "." + c.col + "@" + c.label
	}
	return c.table + "." + c.col
}

func (c textCol) run(ctx context.Context, tx *sql.Tx, ks *keyset) (Count, []Failure, error) {
	cnt := Count{Location: c.name()}
	ok, err := columnExists(ctx, tx, c.table, c.col)
	if err != nil || !ok {
		cnt.Absent = !ok
		return cnt, nil, err
	}
	where := pgIdent(c.col) + " IS NOT NULL"
	if c.where != "" {
		where += " AND " + c.where
	}
	//nolint:gosec // G201: identifiers and the predicate come from the fixed registry
	sel := fmt.Sprintf(`SELECT %s::text, %s FROM %s WHERE %s FOR UPDATE`,
		pgIdent(c.pk), pgIdent(c.col), pgIdent(c.table), where)
	rows, err := collect(ctx, tx, sel)
	if err != nil {
		return cnt, nil, err
	}
	set := "$1"
	if c.bytea {
		set = "convert_to($1, 'UTF8')"
	}
	//nolint:gosec // G201: identifiers come from the fixed registry, quoted by pgIdent
	stmt := fmt.Sprintf(`UPDATE %s SET %s = %s WHERE %s::text = $2`, pgIdent(c.table), pgIdent(c.col), set, pgIdent(c.pk))
	var fails []Failure
	for _, r := range rows {
		if len(r.v) == 0 {
			continue
		}
		out, oc := ks.reseal(string(r.v))
		tally(&cnt, &fails, c.name(), r.pk, oc)
		if oc == rekeyed {
			if _, err := tx.ExecContext(ctx, stmt, out, r.pk); err != nil {
				return cnt, nil, err
			}
		}
	}
	return cnt, fails, nil
}

// jsonField is a string at path inside a jsonb column.
type jsonField struct {
	table, pk, col string
	path           []string
	where          string // extra fixed predicate from the registry
	prefix         string // value prefix kept around the ciphertext
	label          string // distinguishes fields of the same name in different rows
}

func (j jsonField) name() string {
	n := j.table + "." + j.col + "." + strings.Join(j.path, ".")
	if j.label != "" {
		n += "@" + j.label
	}
	return n
}

func (j jsonField) run(ctx context.Context, tx *sql.Tx, ks *keyset) (Count, []Failure, error) {
	cnt := Count{Location: j.name()}
	ok, err := columnExists(ctx, tx, j.table, j.col)
	if err != nil || !ok {
		cnt.Absent = !ok
		return cnt, nil, err
	}
	pathLit := "{" + strings.Join(j.path, ",") + "}"
	where := fmt.Sprintf("%s #>> '%s' IS NOT NULL", pgIdent(j.col), pathLit)
	if j.where != "" {
		where += " AND " + j.where
	}
	//nolint:gosec // G201: identifiers and paths come from the fixed registry
	sel := fmt.Sprintf(`SELECT %s::text, %s #>> '%s' FROM %s WHERE %s FOR UPDATE`,
		pgIdent(j.pk), pgIdent(j.col), pathLit, pgIdent(j.table), where)
	rows, err := collect(ctx, tx, sel)
	if err != nil {
		return cnt, nil, err
	}
	//nolint:gosec // G201: identifiers and paths come from the fixed registry
	stmt := fmt.Sprintf(`UPDATE %s SET %s = jsonb_set(%s, '%s', to_jsonb($1::text)) WHERE %s::text = $2`,
		pgIdent(j.table), pgIdent(j.col), pgIdent(j.col), pathLit, pgIdent(j.pk))
	var fails []Failure
	for _, r := range rows {
		v := string(r.v)
		if v == "" {
			continue
		}
		if j.prefix != "" {
			if !strings.HasPrefix(v, j.prefix) {
				continue // stored without encryption (legacy plaintext): not ours to touch
			}
			v = strings.TrimPrefix(v, j.prefix)
		}
		out, oc := ks.reseal(v)
		tally(&cnt, &fails, j.name(), r.pk, oc)
		if oc == rekeyed {
			if _, err := tx.ExecContext(ctx, stmt, j.prefix+out, r.pk); err != nil {
				return cnt, nil, err
			}
		}
	}
	return cnt, fails, nil
}

// leakedSecret is the sealed secret in exposure_events.details plus its
// keyed fingerprint, which is recomputed under the new key.
type leakedSecret struct{}

func (leakedSecret) name() string { return "exposure_events.details.secret_value_enc" }

func (l leakedSecret) run(ctx context.Context, tx *sql.Tx, ks *keyset) (Count, []Failure, error) {
	cnt := Count{Location: l.name()}
	ok, err := columnExists(ctx, tx, "exposure_events", "details")
	if err != nil || !ok {
		cnt.Absent = !ok
		return cnt, nil, err
	}
	rows, err := collectLeakedSecrets(ctx, tx)
	if err != nil {
		return cnt, nil, err
	}
	var fails []Failure
	for _, r := range rows {
		v := string(r.v)
		oc := failed
		var out, fp string
		switch {
		case !isCipherText(v):
			oc = notCipher
		default:
			if p, err := ks.oldC.DecryptString(v); err == nil {
				if out, err = ks.newC.EncryptString(p); err != nil {
					return cnt, nil, err
				}
				fp, oc = ks.newProtector.Fingerprint(r.tenantID, p), rekeyed
			} else if _, err := ks.newC.DecryptString(v); err == nil {
				oc = already
			}
		}
		tally(&cnt, &fails, l.name(), r.pk, oc)
		if oc == rekeyed {
			if _, err := tx.ExecContext(ctx, `UPDATE exposure_events
				SET details = jsonb_set(jsonb_set(jsonb_set(details, '{secret_value_enc}', to_jsonb($1::text)),
				                        '{secret_fingerprint}', to_jsonb($2::text)),
				                        '{secret_fingerprint_version}', to_jsonb($4::int))
				WHERE id::text = $3 AND tenant_id = $5`, out, fp, r.pk, credential.FingerprintVersionTenant, r.tenantID.String()); err != nil {
				return cnt, nil, err
			}
		}
	}
	return cnt, fails, nil
}

// leakedRow is one sealed leaked secret and its organization, which keys the
// recomputed fingerprint.
type leakedRow struct {
	keyed
	tenantID shared.ID
}

func collectLeakedSecrets(ctx context.Context, tx *sql.Tx) ([]leakedRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id::text, tenant_id::text, details->>'secret_value_enc' FROM exposure_events
		WHERE details->>'secret_value_enc' IS NOT NULL AND details->>'secret_enc_scheme' = $1 FOR UPDATE`,
		credential.SecretSchemeAESGCM)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []leakedRow
	for rows.Next() {
		var r leakedRow
		var tid string
		if err := rows.Scan(&r.pk, &tid, &r.v); err != nil {
			return nil, err
		}
		if r.tenantID, err = shared.IDFromString(tid); err != nil {
			return nil, fmt.Errorf("exposure %s: tenant id: %w", r.pk, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// secretStore is credentials.encrypted_data (raw AES-GCM bytes).
type secretStore struct{}

func (secretStore) name() string { return "credentials.encrypted_data" }

func (s secretStore) run(ctx context.Context, tx *sql.Tx, ks *keyset) (Count, []Failure, error) {
	cnt := Count{Location: s.name()}
	ok, err := columnExists(ctx, tx, "credentials", "encrypted_data")
	if err != nil || !ok {
		cnt.Absent = !ok
		return cnt, nil, err
	}
	rows, err := collect(ctx, tx, `SELECT id::text, encrypted_data FROM credentials WHERE encrypted_data IS NOT NULL FOR UPDATE`)
	if err != nil {
		return cnt, nil, err
	}
	var fails []Failure
	for _, r := range rows {
		if len(r.v) == 0 {
			continue
		}
		oc := failed
		var out []byte
		switch {
		case len(r.v) < minCipherBytes:
			oc = notCipher
		case ks.oldStore != nil && ks.newStore != nil:
			if p, err := ks.oldStore.Decrypt(r.v); err == nil {
				if out, err = ks.newStore.Encrypt(p); err != nil {
					return cnt, nil, err
				}
				oc = rekeyed
			} else if _, err := ks.newStore.Decrypt(r.v); err == nil {
				oc = already
			}
		}
		tally(&cnt, &fails, s.name(), r.pk, oc)
		if oc == rekeyed {
			if _, err := tx.ExecContext(ctx, `UPDATE credentials SET encrypted_data = $1 WHERE id::text = $2`, out, r.pk); err != nil {
				return cnt, nil, err
			}
		}
	}
	return cnt, fails, nil
}

// templateSignature re-signs scanner_templates.signature_hash under the new key.
type templateSignature struct{}

func (templateSignature) name() string { return "scanner_templates.signature_hash" }

func (t templateSignature) run(ctx context.Context, tx *sql.Tx, ks *keyset) (Count, []Failure, error) {
	cnt := Count{Location: t.name()}
	ok, err := columnExists(ctx, tx, "scanner_templates", "signature_hash")
	if err != nil || !ok {
		cnt.Absent = !ok
		return cnt, nil, err
	}
	sigs, err := collect(ctx, tx, `SELECT id::text, convert_to(signature_hash, 'UTF8') FROM scanner_templates
		WHERE signature_hash IS NOT NULL AND signature_hash <> '' FOR UPDATE`)
	if err != nil {
		return cnt, nil, err
	}
	var fails []Failure
	for _, r := range sigs {
		var content []byte
		if err := tx.QueryRowContext(ctx, `SELECT content FROM scanner_templates WHERE id::text = $1`, r.pk).Scan(&content); err != nil {
			return cnt, nil, err
		}
		sig := string(r.v)
		oc := failed
		switch {
		case scannertemplate.VerifySignature(content, ks.oldRaw, sig):
			oc = rekeyed
		case scannertemplate.VerifySignature(content, ks.newRaw, sig):
			oc = already
		}
		if oc == failed {
			cnt.Failed++
			fails = append(fails, Failure{Location: t.name(), Key: r.pk, Reason: "signature matches neither key"})
			continue
		}
		tally(&cnt, &fails, t.name(), r.pk, oc)
		if oc == rekeyed {
			if _, err := tx.ExecContext(ctx, `UPDATE scanner_templates SET signature_hash = $1 WHERE id::text = $2`,
				scannertemplate.ComputeSignature(content, ks.newRaw), r.pk); err != nil {
				return cnt, nil, err
			}
		}
	}
	return cnt, fails, nil
}

// minCipherBytes is nonce (12) + GCM tag (16): anything shorter is not ours.
const minCipherBytes = 28

// sweep looks through every text, bytea and jsonb column for values the OLD
// key still opens. It runs after the registry pass in the same transaction,
// so every registered value is already under NEW and anything the OLD key
// still opens is in a place the registry does not cover.
func sweep(ctx context.Context, tx *sql.Tx, ks *keyset) ([]Failure, error) {
	// Every schema of the database, not only the core one: an extension's
	// own schema (pkg/extension) is swept too, so a value it encrypted with
	// the app key is reported (and the run refused) instead of being left
	// unreadable after the rotation. information_schema lists only what
	// the role may access; a table it may not read is reported below.
	type colRef struct{ schema, table, col, typ string }
	listCols := func() ([]colRef, error) {
		rows, err := tx.QueryContext(ctx, `SELECT c.table_schema, c.table_name, c.column_name, c.data_type
			FROM information_schema.columns c
			JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
			WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema NOT LIKE 'pg\_%'
			  AND t.table_type = 'BASE TABLE'
			  AND c.data_type IN ('text', 'character varying', 'bytea', 'jsonb', 'json')
			ORDER BY 1, 2, 3`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var cols []colRef
		for rows.Next() {
			var c colRef
			if err := rows.Scan(&c.schema, &c.table, &c.col, &c.typ); err != nil {
				return nil, err
			}
			cols = append(cols, c)
		}
		return cols, rows.Err()
	}
	cols, err := listCols()
	if err != nil {
		return nil, err
	}
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&current); err != nil {
		return nil, err
	}
	unreadable, err := unreadableTables(ctx, tx)
	if err != nil {
		return nil, err
	}

	found := map[string]int{}
	for _, c := range cols {
		loc, from := c.table+"."+c.col, pgIdent(c.schema)+"."+pgIdent(c.table)
		if c.schema != current {
			loc = c.schema + "." + loc
		}
		// Identifiers come from information_schema and are quoted.
		//nolint:gosec // G201: quoted catalog identifiers, no user input
		q := fmt.Sprintf(`SELECT '', %s::text FROM %s WHERE %s IS NOT NULL`, pgIdent(c.col), from, pgIdent(c.col))
		if c.typ == "bytea" {
			//nolint:gosec // G201: quoted catalog identifiers, no user input
			q = fmt.Sprintf(`SELECT '', %s FROM %s WHERE length(%s) >= %d`,
				pgIdent(c.col), from, pgIdent(c.col), minCipherBytes)
		}
		vals, err := collect(ctx, tx, q)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", loc, err)
		}
		for _, r := range vals {
			n := 0
			switch c.typ {
			case "jsonb", "json":
				var doc any
				if json.Unmarshal(r.v, &doc) == nil {
					n = countOldInJSON(doc, ks)
				}
			case "bytea":
				if ks.opensOld(string(r.v)) || (ks.oldStore != nil && opensStore(ks.oldStore, r.v)) {
					n = 1
				}
			default:
				if ks.opensOld(string(r.v)) {
					n = 1
				}
			}
			found[loc] += n
		}
	}
	out := make([]Failure, 0, len(found)+len(unreadable))
	for _, t := range unreadable {
		out = append(out, Failure{Location: t, Key: "table",
			Reason: "not readable by this database role, so OLD-key ciphertext there cannot be ruled out; grant SELECT or run as the owner"})
	}
	for loc, n := range found {
		if n == 0 {
			continue
		}
		out = append(out, Failure{Location: loc, Key: fmt.Sprintf("%d value(s)", n),
			Reason: "OLD-key ciphertext in a location cmd/rekey does not cover"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Location < out[j].Location })
	return out, nil
}

func (ks *keyset) opensOld(v string) bool {
	v = strings.TrimPrefix(v, "enc:v1:")
	if len(v) < 40 { // base64 of minCipherBytes
		return false
	}
	_, err := ks.oldC.DecryptString(v)
	return err == nil
}

func opensStore(e *secretstore.Encryptor, raw []byte) bool {
	if len(raw) < minCipherBytes {
		return false
	}
	_, err := e.Decrypt(raw)
	return err == nil
}

func countOldInJSON(doc any, ks *keyset) int {
	switch v := doc.(type) {
	case string:
		if ks.opensOld(v) {
			return 1
		}
	case map[string]any:
		n := 0
		for _, x := range v {
			n += countOldInJSON(x, ks)
		}
		return n
	case []any:
		n := 0
		for _, x := range v {
			n += countOldInJSON(x, ks)
		}
		return n
	}
	return 0
}

// unreadableTables lists the base tables outside the system schemas that the
// role may not read (information_schema hides them from the sweep).
func unreadableTables(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT n.nspname || '.' || c.relname
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
		  AND n.nspname NOT LIKE 'pg\_%'
		  AND NOT (has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT'))
		ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
