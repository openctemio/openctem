package integration

// An exclusion added while a scan job exists reaches that job: a running job
// on an excluded target is taken back (its sensor is told to stop) and handed
// out again without it, and a path exclusion reaches the web scope of jobs
// that were queued or running before it was added.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	scopesvc "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// stopPaths is exclusionPaths with the command service production wires:
// scope re-check and web scope refresh.
func stopPaths(t *testing.T, db *sql.DB, tenant shared.ID, web scopesvc.WebScopeBuilder) *exclusionPaths {
	t.Helper()
	p := newExclusionPaths(t, db, tenant)
	p.cmds = commandapp.NewService(postgres.NewCommandRepository(&postgres.DB{DB: db}),
		logger.New(logger.Config{Level: "error"}),
		commandapp.WithScopeRecheck(p.svc),
		commandapp.WithWebScopeRefresh(scopesvc.NewWebJobGuard(web, nil)))
	return p
}

// webCapable makes the sensor one that runs web-scoped crawls.
func (p *exclusionPaths) webCapable(t *testing.T) {
	t.Helper()
	if _, err := p.db.ExecContext(context.Background(), `UPDATE sensors
		SET reported_tool_names = '{katana}', reported_capabilities = ARRAY['net.confined@1'] WHERE id = $1`,
		p.sensor.String()); err != nil {
		t.Fatal(err)
	}
}

// queueWeb stores a web job through the create guard, as dispatch does.
func (p *exclusionPaths) queueWeb(t *testing.T, tool, target string) shared.ID {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"scanner": tool, "targets": []string{target}})
	cmd, err := commanddom.NewCommand(p.tenant, commanddom.CommandTypeScan, commanddom.CommandPriorityNormal, payload)
	if err != nil {
		t.Fatal(err)
	}
	cmd.DispatchGate = &commanddom.DispatchGate{Tier: 1, ActScope: true, SystemPolicy: "coverage", Intensity: "active"}
	if err := guardedCommands(p.db, scopeService(p.db)).Create(context.Background(), cmd); err != nil {
		t.Fatal(err)
	}
	return cmd.ID
}

type storedCommand struct {
	status, sensor string
	deferred       bool
	payload        map[string]any
}

func readCommand(t *testing.T, db *sql.DB, id shared.ID) storedCommand {
	t.Helper()
	var c storedCommand
	var raw []byte
	if err := db.QueryRowContext(context.Background(),
		`SELECT status, COALESCE(sensor_id::text, ''), COALESCE(scheduled_at > NOW(), FALSE), payload FROM commands WHERE id = $1`,
		id.String()).Scan(&c.status, &c.sensor, &c.deferred, &raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &c.payload); err != nil {
		t.Fatal(err)
	}
	return c
}

func dueAgain(t *testing.T, db *sql.DB, id shared.ID) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), `UPDATE commands SET scheduled_at = NULL WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
}

func stopPass(t *testing.T, p *exclusionPaths) int {
	t.Helper()
	n, err := p.cmds.StopExcludedWork(context.Background())
	if err != nil {
		t.Fatalf("stop pass: %v", err)
	}
	return n
}

func TestExclusionStopsRunningJob(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := stopPaths(t, db, tenant, scopeService(db))
	const keep, drop = "203.0.113.10", "203.0.113.20"

	job := p.queue(t, keep, drop)
	if _, err := p.claim(job); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// An exclusion of nothing the job holds leaves it running.
	seedApprovedExclusion(t, db, tenant, "ip_address", "203.0.113.99")
	stopPass(t, p)
	if c := readCommand(t, db, job); c.status != "acknowledged" {
		t.Fatalf("unrelated exclusion: status %s", c.status)
	}

	seedApprovedExclusion(t, db, tenant, "ip_address", drop)
	stopPass(t, p)
	c := readCommand(t, db, job)
	if c.status != "pending" || c.sensor != "" || !c.deferred {
		t.Fatalf("after the pass: status %s sensor %q deferred %v, want taken back and deferred", c.status, c.sensor, c.deferred)
	}
	cancel, err := postgres.NewCommandRepository(&postgres.DB{DB: db}).CommandsToCancel(ctx, tenant, p.sensor, []string{job.String()})
	if err != nil || !slices.Equal(cancel, []string{job.String()}) {
		t.Fatalf("cancel list %v (%v), want the job", cancel, err)
	}

	dueAgain(t, db, job)
	got, err := p.cmds.Acknowledge(ctx, tenant.String(), p.sensor.String(), job.String())
	if err != nil {
		t.Fatalf("claim again: %v", err)
	}
	var handed map[string]any
	if err := json.Unmarshal(got.Payload, &handed); err != nil {
		t.Fatal(err)
	}
	if targets := payloadTargets(handed); !slices.Equal(targets, []string{keep}) {
		t.Fatalf("handed out %v, want [%s]", targets, keep)
	}
	// The new holder runs it on: nothing left to take back.
	stopPass(t, p)
	if c := readCommand(t, db, job); c.status != "acknowledged" {
		t.Fatalf("second pass: status %s", c.status)
	}
}

func TestExclusionOfEveryTargetEndsRunningJob(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := stopPaths(t, db, tenant, scopeService(db))
	const only = "203.0.113.30"

	job := p.queue(t, only)
	if _, err := p.claim(job); err != nil {
		t.Fatalf("claim: %v", err)
	}
	seedApprovedExclusion(t, db, tenant, "ip_address", only)
	if n := stopPass(t, p); n < 1 {
		t.Fatalf("stopped %d jobs", n)
	}
	dueAgain(t, db, job)
	if got, err := p.claim(job); !errors.Is(err, commandapp.ErrScopeChanged) {
		t.Fatalf("claim: %v %v, want ErrScopeChanged", got, err)
	}
}

func TestPathExclusionReachesQueuedJob(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := stopPaths(t, db, tenant, scopeService(db))

	p.webCapable(t)
	job := p.queueWeb(t, "katana", "https://"+webHost)
	seedPathExclusion(t, db, tenant, webHost, "/admin")
	got, err := p.cmds.Acknowledge(ctx, tenant.String(), p.sensor.String(), job.String())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	var handed map[string]any
	if err := json.Unmarshal(got.Payload, &handed); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(webDenyPaths(handed), []string{"/admin"}) {
		t.Fatalf("handed out deny_paths %v, want [/admin]", webDenyPaths(handed))
	}
}

func TestPathExclusionStopsRunningJob(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := stopPaths(t, db, tenant, scopeService(db))

	p.webCapable(t)
	job := p.queueWeb(t, "katana", "https://"+webHost)
	if _, err := p.claim(job); err != nil {
		t.Fatalf("claim: %v", err)
	}
	seedPathExclusion(t, db, tenant, webHost, "/admin")
	stopPass(t, p)
	if c := readCommand(t, db, job); c.status != "pending" {
		t.Fatalf("status %s, want taken back", c.status)
	}
	dueAgain(t, db, job)
	if _, err := p.claim(job); err != nil {
		t.Fatalf("claim again: %v", err)
	}
	c := readCommand(t, db, job)
	if !slices.Equal(webDenyPaths(c.payload), []string{"/admin"}) {
		t.Fatalf("deny_paths %v, want [/admin]", webDenyPaths(c.payload))
	}
	// Its scope is current now: it keeps running.
	stopPass(t, p)
	if c := readCommand(t, db, job); c.status != "acknowledged" {
		t.Fatalf("second pass: status %s", c.status)
	}
}

// brokenWebScope cannot read the exclusions.
type brokenWebScope struct{ scopesvc.WebScopeBuilder }

func (brokenWebScope) BuildWebScope(context.Context, shared.ID, []string) (*scopesvc.WebScope, error) {
	return nil, errors.New("exclusions cannot be read")
}

func TestWebScopeRefreshFailureWithholds(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := stopPaths(t, db, tenant, brokenWebScope{scopeService(db)})

	p.webCapable(t)
	job := p.queueWeb(t, "katana", "https://"+webHost)
	if got, err := p.claim(job); !errors.Is(err, commandapp.ErrScopeRecheckUnavailable) {
		t.Fatalf("claim: %v %v, want ErrScopeRecheckUnavailable", got, err)
	}
	if c := readCommand(t, db, job); c.status != "pending" {
		t.Fatalf("status %s", c.status)
	}
}

// A job whose new web scope needs a confined sensor is not handed to the
// sensor that asked: the requirement is stored first and placement decides
// at the next claim.
func TestPathExclusionRequiringConfinementIsStoredFirst(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := stopPaths(t, db, tenant, scopeService(db))

	job := p.queueWeb(t, "nuclei", "https://"+webHost)
	seedPathExclusion(t, db, tenant, webHost, "/admin")
	if got, err := p.claim(job); !errors.Is(err, commandapp.ErrScopeRecheckUnavailable) {
		t.Fatalf("claim: %v %v, want ErrScopeRecheckUnavailable", got, err)
	}
	c := readCommand(t, db, job)
	features, _ := c.payload["required_features"].([]any)
	if c.status != "pending" || !slices.Contains(features, any("net.confined@1")) || !slices.Equal(webDenyPaths(c.payload), []string{"/admin"}) {
		t.Fatalf("status %s payload %v", c.status, c.payload)
	}
}
