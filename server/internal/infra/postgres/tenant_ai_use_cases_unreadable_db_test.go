package postgres

import (
	"context"
	"testing"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// One use case whose stored setting does not decode used to fail the whole
// organization's AI settings (a 500 on the settings page). Now the others
// read as stored and the unreadable one fails closed: off, public data only,
// never the default (which could send more data than allowed).
func TestTenantAIUseCases_UnreadableKeyFailsClosed(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewTenantAISettingsRepository(&DB{DB: sqlDB})
	tenant := shared.NewID()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'use cases', $2)`,
		tenant.String(), "ucbad-"+tenant.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})

	triage := aidom.DefaultUseCaseSetting()
	triage.MinConfidence = 0.8
	for _, uc := range []aidom.UseCase{aidom.UseCaseTriage, aidom.UseCaseSummary} {
		if ok, err := repo.SaveUseCase(ctx, tenant, uc, aidom.DefaultUseCaseSetting(), triage); err != nil || !ok {
			t.Fatal(err)
		}
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE tenant_ai_settings
		SET use_cases = jsonb_set(use_cases, '{summary}', '["not", "an", "object"]')
		WHERE tenant_id = $1`, tenant.String()); err != nil {
		t.Fatal(err)
	}

	pol, err := repo.GetUseCases(ctx, tenant)
	if err != nil {
		t.Fatalf("one unreadable use case failed all of them: %v", err)
	}
	if got := pol.For(aidom.UseCaseTriage); got.MinConfidence != 0.8 {
		t.Fatalf("readable use case: %+v", got)
	}
	got := pol.For(aidom.UseCaseSummary)
	if got.Mode != aidom.UseCaseOff || got.Ceiling != aidom.DataClassPublic {
		t.Fatalf("unreadable use case did not fail closed: %+v", got)
	}
}
