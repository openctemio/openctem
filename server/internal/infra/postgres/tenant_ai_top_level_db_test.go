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
				if ok, err := repo.SaveUseCase(ctx, id, aidom.UseCaseTriage, aidom.DefaultUseCaseSetting(), set); err != nil || !ok {
					t.Fatal(err)
				}
				set.Ceiling, set.RestrictedFor = aidom.DataClassPublic, nil
				if ok, err := repo.SaveUseCase(ctx, id, aidom.UseCaseSummary, aidom.DefaultUseCaseSetting(), set); err != nil || !ok {
					t.Fatal(err)
				}
				asst := assistant.DefaultSettings()
				asst.Enabled, asst.Ceiling, asst.RestrictedFor = true, aidom.DataClassRestricted, chosen
				if ok, err := repo.SaveAssistant(ctx, id, assistant.DefaultSettings(), asst); err != nil || !ok {
					t.Fatal(err)
				}
			}
			// save changes the connection settings of a and returns where its requests go then.
			save := func(change func(*tenant.AISettings)) tenant.AIConnection {
				t.Helper()
				cur, err := repo.Get(ctx, a, tenant.AISettings{})
				if err != nil {
					t.Fatal(err)
				}
				next := cur
				change(&next)
				if err := repo.Save(ctx, a, next, cur.UpdatedAt); err != nil {
					t.Fatal(err)
				}
				return next.Connection()
			}
			// check reads what is sent on conn. The stored class is always the chosen one.
			check := func(id shared.ID, conn tenant.AIConnection, want aidom.DataClass, who string) {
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
				if got.Ceiling != aidom.DataClassRestricted || asst.Ceiling != aidom.DataClassRestricted {
					t.Errorf("%s: stored for the use case %q, for the assistant %q, want restricted as chosen", who, got.Ceiling, asst.Ceiling)
				}
				top := want == aidom.DataClassRestricted
				if (got.RestrictedFor != nil) != top || (asst.RestrictedFor != nil) != top {
					t.Errorf("%s: chosen for %+v and %+v", who, got.RestrictedFor, asst.RestrictedFor)
				}
				got, asst = got.At(conn), asst.At(conn)
				if got.Ceiling != want || asst.Ceiling != want {
					t.Errorf("%s: use case sends %q, assistant %q, want %q", who, got.Ceiling, asst.Ceiling, want)
				}
				if got.RestrictedEnded == top || asst.RestrictedEnded == top {
					t.Errorf("%s: the page says it ended: use case %v, assistant %v, want %v", who, got.RestrictedEnded, asst.RestrictedEnded, !top)
				}
				if got.Mode != aidom.UseCaseOff || got.MinConfidence != 0.9 || !asst.Enabled || pol.For(aidom.UseCaseSummary).Ceiling != aidom.DataClassPublic {
					t.Errorf("%s: other settings changed: %+v %+v", who, pol, asst)
				}
			}
			at := save(tc.change)
			check(a, at, tc.want, "changed organization")
			check(b, first.Connection(), aidom.DataClassRestricted, "another organization")

			// Back at the first connection nobody has chosen it again.
			at = save(func(s *tenant.AISettings) {
				s.Mode, s.Provider, s.BaseURL, s.ModelOverride = first.Mode, first.Provider, first.BaseURL, first.ModelOverride
			})
			check(a, at, tc.want, "back at the first connection")
			if tc.want == aidom.DataClassRestricted {
				return
			}

			// A choice for the first connection that is written just after a change to
			// another one does not count there, and ends with the way back.
			at = save(tc.change)
			late := aidom.DefaultUseCaseSetting()
			late.Mode, late.MinConfidence, late.Ceiling, late.RestrictedFor = aidom.UseCaseOff, 0.9, aidom.DataClassRestricted, chosen
			pol, err := repo.GetUseCases(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := repo.SaveUseCase(ctx, a, aidom.UseCaseTriage, pol.For(aidom.UseCaseTriage), late); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if pol, err = repo.GetUseCases(ctx, a); err != nil {
				t.Fatal(err)
			}
			if got := pol.For(aidom.UseCaseTriage).At(at); got.Ceiling != tc.want || !got.RestrictedEnded {
				t.Errorf("a late choice for the first connection: %+v", got)
			}
			at = save(func(s *tenant.AISettings) {
				s.Mode, s.Provider, s.BaseURL, s.ModelOverride = first.Mode, first.Provider, first.BaseURL, first.ModelOverride
			})
			check(a, at, tc.want, "back after a late choice")
		})
	}
}

// The upgrade names the connection of the choices for an own provider. One for the
// platform's model needs the mark now: it is left in the row and does not count, also
// after the way back and up again.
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
	platform := add("platform", `{"enabled": true, "ceiling": "restricted"}`, `{"triage": {"mode": "suggest", "ceiling": "restricted", "min_confidence": 0.85},
		"remediation": {"mode": "suggest", "ceiling": "restricted", "min_confidence": 0.85}, "summary": {"mode": "auto_apply", "ceiling": "restricted", "min_confidence": 0.9}}`)
	ended := add("own", `{"enabled": true, "ceiling": "restricted"}`, top)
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
	// unmarked is the class each place sends to the platform's model without a mark.
	unmarked := func(when string) {
		t.Helper()
		conn := tenant.AIConnection{ID: tenant.AIConnectionPlatform}
		asst, err := repo.GetAssistant(ctx, platform)
		if err != nil {
			t.Fatal(err)
		}
		if got := asst.At(conn).Ceiling; got != aidom.DataClassInternal {
			t.Errorf("%s: the assistant sends %s to the platform's model without a mark", when, got)
		}
		pol, err := repo.GetUseCases(ctx, platform)
		if err != nil {
			t.Fatal(err)
		}
		for _, uc := range aidom.UseCases() {
			if got := pol.For(uc).At(conn).Ceiling; got != aidom.DataClassInternal {
				t.Errorf("%s: %s sends %s to the platform's model without a mark", when, uc, got)
			}
		}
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

		if round == 1 {
			conn := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: "openai_compatible", BaseURL: "https://ai.example.org/v1", Model: "m2"}
			asst, err := repo.GetAssistant(ctx, ended)
			if err != nil {
				t.Fatal(err)
			}
			if a, u := asst.At(conn).Ceiling, triage(ended).At(conn).Ceiling; a != aidom.DataClassInternal || u != aidom.DataClassInternal || !asst.Enabled {
				t.Errorf("an ended choice after down and up: assistant %s, use case %s", a, u)
			}
		}
		unmarked([]string{"after the upgrade", "down and up again"}[round])
		if after[platform] != before[platform] {
			t.Fatalf("round %d: the choice for the platform's model changed: %s", round, after[platform])
		}
		if round == 0 {
			// A choice that ended with a change of the connection does not come back.
			cur, err := repo.Get(ctx, ended, tenant.AISettings{})
			if err != nil {
				t.Fatal(err)
			}
			next := cur
			next.ModelOverride = "m2"
			if err := repo.Save(ctx, ended, next, cur.UpdatedAt); err != nil {
				t.Fatal(err)
			}
			testdb.Migrate(t, raw, dir, v, v, true)
			if got := rows(); got[own] != before[own] || got[platform] != before[platform] || got[low] != before[low] {
				t.Fatalf("down: %v, want %v", got, before)
			}
		}
	}
}
