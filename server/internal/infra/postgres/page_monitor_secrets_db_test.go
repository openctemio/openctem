package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"testing"
	"time"

	contentruleapp "github.com/openctemio/openctem/server/internal/app/contentrule"
	"github.com/openctemio/openctem/server/internal/app/contentrule/builtin"
	pagemonapp "github.com/openctemio/openctem/server/internal/app/pagemon"
	"github.com/openctemio/openctem/server/pkg/domain/contentrule"
	"github.com/openctemio/openctem/server/pkg/domain/pagemon"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// rulesByTenant gives each organization its own rules.
type rulesByTenant map[shared.ID][]contentrule.EnabledRule

func (r rulesByTenant) EnabledRules(_ context.Context, tenantID shared.ID) ([]contentrule.EnabledRule, error) {
	return r[tenantID], nil
}

func builtinSecretRules(t *testing.T) []contentrule.EnabledRule {
	t.Helper()
	packs, err := builtin.Packs()
	if err != nil {
		t.Fatal(err)
	}
	var out []contentrule.EnabledRule
	for _, p := range packs {
		if p.Kind != string(contentrule.KindSecret) {
			continue
		}
		for _, data := range p.Files {
			rules, err := contentrule.ParseFile(data)
			if err != nil {
				continue // not a rules file
			}
			for _, rule := range rules {
				out = append(out, contentrule.EnabledRule{Kind: contentrule.KindSecret, Rule: rule, Version: 1})
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no built-in secret rules")
	}
	return out
}

type storedExposure struct {
	id, assetID, state, url, row string
	line, column                 int
	lastSeen                     time.Time
}

func storedExposures(t *testing.T, db *sql.DB, tenant shared.ID) []storedExposure {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `
		SELECT id, asset_id, state, details->>'url', (details->>'line')::int, (details->>'column')::int, last_seen_at, e::text
		FROM exposure_events e WHERE tenant_id = $1 AND source = 'detection-rules' ORDER BY created_at`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []storedExposure
	for rows.Next() {
		var e storedExposure
		if err := rows.Scan(&e.id, &e.assetID, &e.state, &e.url, &e.line, &e.column, &e.lastSeen, &e.row); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Secrets on watched pages and scripts become exposures of the watch's asset,
// masked, once, through the real schema. Requires DATABASE_URL.
func TestPageMonitorSecrets(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	repo := NewPageMonitorRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	origin := func(tn shared.ID, name string) shared.ID {
		t.Helper()
		id := shared.NewID()
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, status)
			VALUES ($1, $2, $3, 'service', 'http', 'active')`, id.String(), tn.String(), name); err != nil {
			t.Fatal(err)
		}
		return id
	}
	shop := origin(tenant, "https://shop.example.com")
	origin(other, "https://shop.example.com")

	// Made-up values in the shape of real keys.
	ghToken := "ghp_" + strings.Repeat("a1B2c3", 6)
	glToken := "glpat-" + strings.Repeat("x9Y8z", 4)

	orgRules := rulesByTenant{}
	var logs bytes.Buffer
	quiet := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	writer := NewEASMExposureWriter(db, NewEASMAlerter(db))
	fp := vulnerability.NewSecretFingerprinter([]byte(strings.Repeat("k", 32)))
	rules := contentruleapp.NewService(nil, orgRules, writer, nil, fp, quiet)

	now := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	svc := pagemonapp.NewService(repo, pmScope{}, logger.NewNop())
	svc.SetContentScanner(rules)
	svc.SetClock(func() time.Time { return now })
	report := func(tn shared.ID, url, body string) {
		t.Helper()
		now = now.Add(time.Minute)
		if taken, skipped := svc.RecordReport(ctx, tn, "httpx", []pagemon.Item{pmCapture(url, body, now)}); taken != 1 || skipped != 0 {
			t.Fatalf("report %s: taken %d skipped %d", url, taken, skipped)
		}
	}
	watch := func(tn shared.ID, url, mode string) {
		t.Helper()
		if _, err := svc.CreateWatch(ctx, tn, nil, pagemonapp.WatchInput{URL: url, Mode: mode}); err != nil {
			t.Fatal(err)
		}
	}
	watch(tenant, "https://shop.example.com/", "full")
	watch(other, "https://shop.example.com/", "full")

	// A rule added after the first fetch finds the value in unchanged content.
	page := "<html><head>\n<script src=\"/static/app.11aa22bb.js\"></script></head><body>\n<script>var t = \"" + ghToken +
		"\"; var u = \"" + ghToken + "\"</script>\n</body></html>"
	report(tenant, "https://shop.example.com/", page)
	if got := storedExposures(t, sqlDB, tenant); len(got) != 0 {
		t.Fatalf("found without rules: %+v", got)
	}
	orgRules[tenant] = builtinSecretRules(t)
	rules.Invalidate(tenant)
	report(tenant, "https://shop.example.com/", page)
	got := storedExposures(t, sqlDB, tenant)
	if len(got) != 1 || got[0].assetID != shop.String() || got[0].url != "https://shop.example.com/" || got[0].line != 3 || got[0].column < 2 {
		t.Fatalf("one exposure for the same value twice: %+v", got)
	}
	first := got[0]

	// Seen again: still one, last_seen moves.
	if _, err := sqlDB.ExecContext(ctx, `UPDATE exposure_events SET last_seen_at = now() - interval '2 days' WHERE id = $1`, first.id); err != nil {
		t.Fatal(err)
	}
	report(tenant, "https://shop.example.com/", page)
	got = storedExposures(t, sqlDB, tenant)
	if len(got) != 1 || got[0].id != first.id || time.Since(got[0].lastSeen) > 24*time.Hour {
		t.Fatalf("second sighting: %+v", got)
	}

	// What a person closed stays closed.
	for _, state := range []string{"resolved", "false_positive", "accepted"} {
		if _, err := sqlDB.ExecContext(ctx, `UPDATE exposure_events SET state = $2 WHERE id = $1`, first.id, state); err != nil {
			t.Fatal(err)
		}
		report(tenant, "https://shop.example.com/", page)
		if got = storedExposures(t, sqlDB, tenant); len(got) != 1 || got[0].state != state {
			t.Fatalf("%s reopened or doubled: %+v", state, got)
		}
	}

	// The other organization watches the same address and has no rule: the
	// first one's rules and exposures stay its own.
	report(other, "https://shop.example.com/", page)
	if got := storedExposures(t, sqlDB, other); len(got) != 0 {
		t.Fatalf("another organization's rules ran: %+v", got)
	}

	// A rebuilt bundle (new hash in its name) is the same script: one
	// exposure, and it stays closed.
	script := func(url string) {
		t.Helper()
		report(tenant, url, "const k = '"+glToken+"'")
	}
	script("https://shop.example.com/static/app.11aa22bb.js")
	before := storedExposures(t, sqlDB, tenant)
	if len(before) != 2 {
		t.Fatalf("script secret: %+v", before)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE exposure_events SET state = 'false_positive' WHERE id = $1`, before[1].id); err != nil {
		t.Fatal(err)
	}
	report(tenant, "https://shop.example.com/", strings.ReplaceAll(page, "11aa22bb", "33cc44dd"))
	script("https://shop.example.com/static/app.33cc44dd.js")
	after := storedExposures(t, sqlDB, tenant)
	if len(after) != 2 || after[1].id != before[1].id || after[1].state != "false_positive" ||
		after[1].url != "https://shop.example.com/static/app.33cc44dd.js" {
		t.Fatalf("rebuilt bundle: %+v", after)
	}

	// A secret in the watched address is not copied into the exposure.
	watch(tenant, "https://shop.example.com/app.js?access_token=Kettle7QuarryMoss9", "")
	report(tenant, "https://shop.example.com/app.js?access_token=Kettle7QuarryMoss9", "x = '"+glToken+"'")
	got = storedExposures(t, sqlDB, tenant)
	if len(got) != 3 || !strings.Contains(got[2].url, "/app.js?access_token=") || strings.Contains(got[2].row, "Kettle7") {
		t.Fatalf("address secret: %+v", got)
	}

	// The values are in no stored row and no log line.
	var stored strings.Builder
	for _, table := range []string{"exposure_events", "web_snapshots", "web_changes", "notification_outbox"} {
		var text string
		if err := sqlDB.QueryRowContext(ctx, `SELECT COALESCE(string_agg(x::text, E'\n'), '') FROM `+table+` x WHERE tenant_id = $1`,
			tenant.String()).Scan(&text); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		stored.WriteString(text)
	}
	for _, secret := range []string{ghToken, glToken} {
		if strings.Contains(stored.String(), secret) || strings.Contains(logs.String(), secret) {
			t.Errorf("a secret value was stored or logged")
		}
	}
}
