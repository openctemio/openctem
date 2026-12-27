package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

var storedProviders = []tenant.LLMProvider{
	tenant.LLMProviderClaude, tenant.LLMProviderOpenAI, tenant.LLMProviderGemini,
	tenant.LLMProviderOpenAICompatible, tenant.LLMProviderAnthropicCompatible,
	tenant.LLMProviderOpenAIResponses, tenant.LLMProviderGeminiCompatible,
}

// The organization AI settings table: defaults without a row, a round trip,
// per-organization isolation, a stored auto-triage policy overriding the
// platform default key by key, and the key being stored as given (the caller
// encrypts) and deleted with the organization. Requires DATABASE_URL.
func TestTenantAISettingsRepository(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	r := NewTenantAISettingsRepository(&DB{DB: sqlDB})

	a, b := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{a, b} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'ai settings', $2)`, id.String(), "tai-"+id.String()); err != nil {
			t.Fatal(err)
		}
		id := id
		t.Cleanup(func() {
			_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		})
	}

	defaults := tenant.AISettings{AutoTriageEnabled: true, AutoTriageSeverities: []string{"critical"}, AutoTriageDelaySeconds: 60}
	got, err := r.Get(ctx, a, defaults)
	if err != nil || got.OptedIn() || got.Mode != "" || !got.AutoTriageEnabled || got.APIKey != "" {
		t.Fatalf("no row must give the defaults: %+v %v", got, err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	userID := shared.NewID().String()
	in := tenant.AISettings{
		Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: "https://llm.example.com/v1", ModelOverride: "llama3",
		APIKey: "Y2lwaGVydGV4dA==", KeyLast4: "wxyz", KeyUpdatedAt: &now, KeyUpdatedBy: userID,
		EnabledAt: &now, EnabledBy: userID, UpdatedBy: userID, SignIn: "api-key", PerMinute: 120, AnswerSeconds: 360,
		HeadersEnc: "aGVhZGVycw==", HeaderNames: []string{"x-gateway-key", "x-route"}, CAPEM: "-----BEGIN CERTIFICATE-----",
	}
	if err := r.Save(ctx, a, in, nil); err != nil {
		t.Fatal(err)
	}
	// A second first-write (nil expected) must not overwrite the row.
	if err := r.Save(ctx, a, in, nil); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("insert over an existing row: err = %v, want conflict", err)
	}
	got, err = r.Get(ctx, a, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != tenant.AIModeBYOK || got.Provider != in.Provider || got.BaseURL != in.BaseURL || got.ModelOverride != "llama3" ||
		got.APIKey != in.APIKey || got.KeyLast4 != "wxyz" || got.KeyUpdatedBy != userID || !got.OptedIn() || got.EnabledBy != userID ||
		got.KeyUpdatedAt == nil || !got.KeyUpdatedAt.Equal(now) {
		t.Fatalf("round trip: %+v", got)
	}
	if got.SignIn != "api-key" || got.PerMinute != 120 || got.AnswerSeconds != 360 {
		t.Fatalf("sign-in and limits: %+v", got)
	}
	if got.HeadersEnc != in.HeadersEnc || !slices.Equal(got.HeaderNames, in.HeaderNames) {
		t.Fatalf("extra headers: %q %v, want %q %v", got.HeadersEnc, got.HeaderNames, in.HeadersEnc, in.HeaderNames)
	}
	if got.CAPEM != in.CAPEM {
		t.Fatalf("authority: %q", got.CAPEM)
	}
	if !got.AutoTriageEnabled || got.AutoTriageDelaySeconds != 60 {
		t.Fatalf("an unset policy keeps the platform defaults: %+v", got)
	}

	// Isolation: another organization sees none of it.
	other, err := r.Get(ctx, b, defaults)
	if err != nil || other.OptedIn() || other.APIKey != "" || other.Provider != "" {
		t.Fatalf("organization B must be untouched: %+v %v", other, err)
	}

	// An explicit policy wins over the platform default, key by key, and Save
	// does not touch it.
	if _, err := sqlDB.ExecContext(ctx, `UPDATE tenant_ai_settings SET policy = '{"auto_triage_enabled": false}' WHERE tenant_id = $1`, a.String()); err != nil {
		t.Fatal(err)
	}
	in.ModelOverride, in.Provider, in.SignIn, in.PerMinute, in.AnswerSeconds = "llama3.1", tenant.LLMProviderAnthropicCompatible, "", 0, 0
	read := got.UpdatedAt
	if err := r.Save(ctx, a, in, read); err != nil {
		t.Fatal(err)
	}
	// A save based on the older read is refused and changes nothing.
	stale := in
	stale.ModelOverride = "stale"
	if err := r.Save(ctx, a, stale, read); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale save: err = %v, want conflict", err)
	}
	got, _ = r.Get(ctx, a, defaults)
	if got.AutoTriageEnabled || got.AutoTriageDelaySeconds != 60 || len(got.AutoTriageSeverities) != 1 || got.ModelOverride != "llama3.1" {
		t.Fatalf("explicit opt-out must stay sticky and the rest default: %+v", got)
	}

	if got.Provider != tenant.LLMProviderAnthropicCompatible || got.SignIn != "" || got.PerMinute != 0 || got.AnswerSeconds != 0 {
		t.Fatalf("back to the defaults: %+v", got)
	}

	// Extra headers are removed as a whole.
	in.HeadersEnc, in.HeaderNames, in.CAPEM = "", nil, ""
	if err := r.Save(ctx, a, in, got.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	if got, err = r.Get(ctx, a, defaults); err != nil || got.HeadersEnc != "" || got.HeaderNames != nil || got.CAPEM != "" {
		t.Fatalf("removed headers: %+v %v", got, err)
	}

	// Every provider the product knows can be stored.
	for _, p := range storedProviders {
		in.Provider = p
		if err := r.Save(ctx, a, in, got.UpdatedAt); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if got, err = r.Get(ctx, a, defaults); err != nil || got.Provider != p {
			t.Fatalf("%s: %+v %v", p, got, err)
		}
	}

	// Removing the key stores NULL, not an empty string.
	in.APIKey, in.KeyLast4, in.KeyUpdatedAt, in.KeyUpdatedBy = "", "", nil, ""
	got, _ = r.Get(ctx, a, defaults)
	if got.ModelOverride != "llama3.1" {
		t.Fatalf("the stale save must not be applied: %+v", got)
	}
	if err := r.Save(ctx, a, in, got.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	var isNull bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT key_enc IS NULL FROM tenant_ai_settings WHERE tenant_id = $1`, a.String()).Scan(&isNull); err != nil || !isNull {
		t.Fatalf("key_enc must be NULL after removing the key: %v %v", isNull, err)
	}

	// Deleted with the organization.
	if _, err := sqlDB.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, a.String()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM tenant_ai_settings WHERE tenant_id = $1`, a.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("settings must go with the organization: %d %v", n, err)
	}
}
