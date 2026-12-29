package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Data class restricted belongs to the connection it was chosen for
// (tenant.AITopLevel), on the real table. Requires DATABASE_URL.

func topLevelOrg(t *testing.T, db *DB) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO tenants (id, name, slug) VALUES ($1, 'top level', $2)`, id.String(), "tl-"+id.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
	})
	return id
}

func TestTenantAITopLevel_SaveEndsIt_DB(t *testing.T) {
	db := &DB{DB: openSensorDB(t)}
	repo := NewTenantAISettingsRepository(db)
	ctx := context.Background()

	for name, tc := range map[string]struct {
		change func(*tenant.AISettings)
		want   aidom.DataClass
	}{
		"another provider":    {func(s *tenant.AISettings) { s.Provider = "openai" }, aidom.DataClassInternal},
		"another address":     {func(s *tenant.AISettings) { s.BaseURL = "https://other.example.org/v1" }, aidom.DataClassInternal},
		"another model":       {func(s *tenant.AISettings) { s.ModelOverride = "m2" }, aidom.DataClassInternal},
		"the platform's":      {func(s *tenant.AISettings) { s.Mode = tenant.AIModePlatform }, aidom.DataClassInternal},
		"another key":         {func(s *tenant.AISettings) { s.APIKey, s.KeyLast4 = "enc2", "5678" }, aidom.DataClassRestricted},
		"more at a time only": {func(s *tenant.AISettings) { s.MaxParallel = 3 }, aidom.DataClassRestricted},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := topLevelOrg(t, db), topLevelOrg(t, db)
			now := time.Now().UTC().Truncate(time.Microsecond)
			first := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: "openai_compatible", BaseURL: "https://ai.example.org/v1",
				ModelOverride: "m1", APIKey: "enc", KeyLast4: "1234", UpdatedAt: &now}
			first.SetOptIn(true, "admin", now)
			chosen := first.Connection().ChosenTopLevel()
			for _, id := range []shared.ID{a, b} {
				if err := repo.Save(ctx, id, first, nil); err != nil {
					t.Fatal(err)
				}
				set := aidom.DefaultUseCaseSetting()
				set.Mode, set.MinConfidence, set.Ceiling, set.RestrictedFor = aidom.UseCaseOff, 0.9, aidom.DataClassRestricted, chosen
				if err := repo.SaveUseCase(ctx, id, aidom.UseCaseTriage, set); err != nil {
					t.Fatal(err)
				}
				set.Ceiling, set.RestrictedFor = aidom.DataClassPublic, nil
				if err := repo.SaveUseCase(ctx, id, aidom.UseCaseSummary, set); err != nil {
					t.Fatal(err)
				}
				asst := assistant.DefaultSettings()
				asst.Enabled, asst.Ceiling, asst.RestrictedFor = true, aidom.DataClassRestricted, chosen
				if err := repo.SaveAssistant(ctx, id, asst); err != nil {
					t.Fatal(err)
				}
			}
			cur, err := repo.Get(ctx, a, tenant.AISettings{})
			if err != nil {
				t.Fatal(err)
			}
			next := cur
			tc.change(&next)
			later := cur.UpdatedAt.Add(time.Second)
			next.UpdatedAt = &later
			if err := repo.Save(ctx, a, next, cur.UpdatedAt); err != nil {
				t.Fatal(err)
			}
			check := func(id shared.ID, want aidom.DataClass, who string) {
				t.Helper()
				pol, err := repo.GetUseCases(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				asst, err := repo.GetAssistant(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				got := pol.For(aidom.UseCaseTriage)
				if got.Ceiling != want || asst.Ceiling != want {
					t.Errorf("%s: use case %q, assistant %q, want %q", who, got.Ceiling, asst.Ceiling, want)
				}
				if top := want == aidom.DataClassRestricted; (got.RestrictedFor != nil) != top || (asst.RestrictedFor != nil) != top {
					t.Errorf("%s: chosen for %+v and %+v", who, got.RestrictedFor, asst.RestrictedFor)
				}
				if got.Mode != aidom.UseCaseOff || got.MinConfidence != 0.9 || !asst.Enabled || pol.For(aidom.UseCaseSummary).Ceiling != aidom.DataClassPublic {
					t.Errorf("%s: other settings changed: %+v %+v", who, pol, asst)
				}
			}
			check(a, tc.want, "changed organization")
			check(b, aidom.DataClassRestricted, "another organization")
		})
	}
}

// The upgrade ties the choices that exist to today's connection; the first start
// names the platform's model; another model ends them; the way back forgets the
// connection and keeps the choice.
func TestTenantAITopLevel_Migration_DB(t *testing.T) {
	dir := "../../../migrations"
	raw := testdb.PrivateDatabase(t, "ai_top_level", dir)
	db := &DB{DB: raw}
	repo := NewTenantAISettingsRepository(db)
	ctx := context.Background()
	v := testdb.MigrationVersion(t, dir, "ai_top_level_per_connection")
	testdb.Migrate(t, raw, dir, v, v, true)

	add := func(source, asst, useCases string) shared.ID {
		t.Helper()
		id := topLevelOrg(t, db)
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, assistant, use_cases)
			VALUES ($1, $2, 'openai_compatible', 'https://ai.example.org/v1', 'm1', $3, $4)`, id.String(), source, asst, useCases); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const top = `{"triage": {"mode": "auto_apply", "ceiling": "restricted", "min_confidence": 0.93}, "summary": {"mode": "off", "ceiling": "public", "min_confidence": 0.85}}`
	own := add("own", `{"enabled": true, "ceiling": "restricted"}`, top)
	platform := add("platform", `{"enabled": true, "ceiling": "restricted"}`, top)
	low := add("own", `{"ceiling": "internal"}`, `{"triage": {"mode": "suggest", "ceiling": "internal", "min_confidence": 0.85}}`)
	empty := add("platform", `{}`, `{}`)
	rows := func() map[shared.ID][2]string {
		out := map[shared.ID][2]string{}
		for _, id := range []shared.ID{own, platform, low, empty} {
			var a, u string
			if err := db.QueryRowContext(ctx, `SELECT assistant::text, use_cases::text FROM tenant_ai_settings WHERE tenant_id = $1`, id.String()).Scan(&a, &u); err != nil {
				t.Fatal(err)
			}
			out[id] = [2]string{a, u}
		}
		return out
	}
	before := rows()
	triage := func(id shared.ID) aidom.UseCaseSetting {
		t.Helper()
		pol, err := repo.GetUseCases(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if s := pol.For(aidom.UseCaseSummary); s.Ceiling != aidom.DataClassPublic || s.RestrictedFor != nil {
			t.Fatalf("the other use case changed: %+v", s)
		}
		return pol.For(aidom.UseCaseTriage)
	}
	at := func(name string) aidom.DataClass {
		return triage(platform).At(tenant.AIConnection{ID: tenant.AIConnectionPlatform, Platform: name}).Ceiling
	}

	for round := range 2 {
		testdb.Migrate(t, raw, dir, v, v, false)
		after := rows()
		if after[low] != before[low] || after[empty] != before[empty] {
			t.Fatalf("round %d: organizations without restricted changed: %v", round, after)
		}
		conn := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: "openai_compatible", BaseURL: "https://ai.example.org/v1", Model: "m1"}
		asst, err := repo.GetAssistant(ctx, own)
		if err != nil {
			t.Fatal(err)
		}
		if got := triage(own); got.At(conn).Ceiling != aidom.DataClassRestricted || got.MinConfidence != 0.93 || asst.At(conn).Ceiling != aidom.DataClassRestricted || !asst.Enabled {
			t.Fatalf("own provider: %+v %+v", got, asst)
		}
		conn.Model = "m2"
		if triage(own).At(conn).Ceiling != aidom.DataClassInternal || asst.At(conn).Ceiling != aidom.DataClassInternal {
			t.Fatal("own provider: restricted counts for another model")
		}

		if !triage(platform).RestrictedFor.Kept || at("p1") != aidom.DataClassRestricted {
			t.Fatalf("platform's model: %+v", triage(platform))
		}
		if asst, err = repo.GetAssistant(ctx, platform); err != nil || asst.At(tenant.AIConnection{ID: tenant.AIConnectionPlatform, Platform: "p1"}).Ceiling != aidom.DataClassInternal {
			t.Fatalf("the assistant never sent restricted data to the platform's model: %+v %v", asst, err)
		}
		// The first start names the model, the second changes nothing.
		if n, err := repo.NameKeptTopLevels(ctx, "p1"); err != nil || n != 1 {
			t.Fatalf("named %d %v, want 1", n, err)
		}
		if n, err := repo.NameKeptTopLevels(ctx, "p1"); err != nil || n != 0 {
			t.Fatalf("named again %d %v, want 0", n, err)
		}
		if at("p1") != aidom.DataClassRestricted || at("p2") != aidom.DataClassInternal {
			t.Fatal("a kept choice counts for another model")
		}
		if triage(own).RestrictedFor.Platform != "" {
			t.Fatal("a choice for the own provider was named")
		}
		if round == 0 {
			testdb.Migrate(t, raw, dir, v, v, true)
			if got := rows(); got[own] != before[own] || got[platform] != before[platform] || got[low] != before[low] {
				t.Fatalf("down: %v, want %v", got, before)
			}
			continue
		}
		// A start with another model ends it, also when the first one comes back.
		if n, err := repo.NameKeptTopLevels(ctx, "p2"); err != nil || n != 1 {
			t.Fatalf("ended %d %v, want 1", n, err)
		}
		if _, err := repo.NameKeptTopLevels(ctx, "p1"); err != nil || at("p1") != aidom.DataClassInternal || triage(platform).RestrictedFor == nil {
			t.Fatalf("after another model: %+v %v", triage(platform), err)
		}
	}
}
