package postgres

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Two people read an AI setting. The first tightens it, the second then saves what
// they decided on the old value: it is not written, and the first stays.
func TestAISettings_SecondWriterDoesNotOverwrite_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewTenantAISettingsRepository(&DB{DB: sqlDB})
	for name, older := range map[string]bool{"no settings yet": false, "settings of an older release": true} {
		t.Run(name, func(t *testing.T) {
			org := shared.NewID()
			_, err := sqlDB.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'ai limits', $2)`, org.String(), "ail-"+org.String())
			require.NoError(t, err)
			t.Cleanup(func() {
				_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, org.String())
			})
			if older { // some keys are missing
				_, err = sqlDB.ExecContext(ctx, `INSERT INTO tenant_ai_settings (tenant_id, policy, use_cases, assistant)
					VALUES ($1, '{"auto_triage_enabled": true}', '{"triage": {"mode": "suggest"}}', '{"enabled": true}')`, org.String())
				require.NoError(t, err)
			}

			read, err := repo.Get(ctx, org, tenant.AISettings{})
			require.NoError(t, err)
			ok, err := repo.SaveAutoTriagePolicy(ctx, org, read.StoredPolicy, tenant.AutoTriagePolicy{Severities: []string{"critical"}})
			require.NoError(t, err)
			require.True(t, ok)
			ok, err = repo.SaveAutoTriagePolicy(ctx, org, read.StoredPolicy, tenant.AutoTriagePolicy{Enabled: true, Severities: []string{"low"}})
			require.NoError(t, err)
			require.False(t, ok, "automatic triage was written over a newer one")
			now, err := repo.Get(ctx, org, tenant.AISettings{})
			require.NoError(t, err)
			require.Equal(t, []string{"critical"}, now.AutoTriageSeverities)

			pol, err := repo.GetUseCases(ctx, org)
			require.NoError(t, err)
			before := pol.For(aidom.UseCaseTriage)
			off, on := before, before
			off.Mode, on.Mode = aidom.UseCaseOff, aidom.UseCaseAutoApply
			ok, err = repo.SaveUseCase(ctx, org, aidom.UseCaseTriage, before, off)
			require.NoError(t, err)
			require.True(t, ok)
			ok, err = repo.SaveUseCase(ctx, org, aidom.UseCaseTriage, before, on)
			require.NoError(t, err)
			require.False(t, ok, "a use case was written over a newer one")
			pol, err = repo.GetUseCases(ctx, org)
			require.NoError(t, err)
			require.Equal(t, aidom.UseCaseOff, pol.For(aidom.UseCaseTriage).Mode)

			was, err := repo.GetAssistant(ctx, org)
			require.NoError(t, err)
			less, more := was, was
			less.HourlyLimit, more.HourlyLimit = 1, 100
			ok, err = repo.SaveAssistant(ctx, org, was, less)
			require.NoError(t, err)
			require.True(t, ok)
			ok, err = repo.SaveAssistant(ctx, org, was, more)
			require.NoError(t, err)
			require.False(t, ok, "the assistant was written over a newer one")
			got, err := repo.GetAssistant(ctx, org)
			require.NoError(t, err)
			require.Equal(t, 1, got.HourlyLimit)
		})
	}
}
