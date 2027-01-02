package integration

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	notifyapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type capturedEvents struct {
	mu  sync.Mutex
	got []outbox.EnqueueParams
}

func (c *capturedEvents) Enqueue(_ context.Context, p outbox.EnqueueParams) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.EventType == "ci.secret_found" {
		c.got = append(c.got, p)
	}
	return nil
}

const (
	roleOwnerID = "00000000-0000-0000-0000-000000000001"
	roleAdminID = "00000000-0000-0000-0000-000000000002"
	noticeRepo  = "github.com/acme/api"
)

// secretRig is a CI rig with the notices wired as the server wires them.
type secretRig struct {
	*providerRig
	cfg    *cirun.TrustConfig
	events *capturedEvents
	runs   int
}

func newSecretRig(t *testing.T) *secretRig {
	t.Helper()
	r := &secretRig{providerRig: newProviderRig(t), events: &capturedEvents{}}
	log := logger.NewNop()
	r.svc.SetSecretExposure(cirunapp.NewSecretExposure(r.repo, postgres.NewRemediationTaskRepository(r.db), log))
	notifications := postgres.NewNotificationRepository(r.db)
	alerts := cirunapp.NewAdminAlerts(postgres.NewMemberLifecycleRepository(r.db),
		notifyapp.NewNotificationService(notifications, nil, log), r.events, log)
	alerts.SetOwners(r.repo)
	alerts.SetReaders(notifications)
	r.svc.SetSecretNotices(alerts)
	r.cfg = r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})
	return r
}

func (r *secretRig) exec(q string, args ...any) {
	r.t.Helper()
	_, err := r.db.ExecContext(context.Background(), q, args...)
	require.NoError(r.t, err)
}

func (r *secretRig) count(q string, args ...any) int {
	r.t.Helper()
	var n int
	require.NoError(r.t, r.db.QueryRowContext(context.Background(), q, args...).Scan(&n))
	return n
}

// member seeds an active member, with a system role when roleID is set.
func (r *secretRig) member(roleID string) shared.ID {
	r.t.Helper()
	id := shared.NewID()
	r.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'p')`, id.String(), id.String()+"@acme.test")
	// The owner role is given only to somebody whose membership is an owner's.
	membership := "member"
	if roleID == roleOwnerID {
		membership = "owner"
	}
	r.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id.String(), r.tenant.String(), membership)
	if roleID != "" {
		r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, id.String(), r.tenant.String(), roleID)
	}
	return id
}

// scan runs a push of the default branch that reports the findings.
func (r *secretRig) scan(findings ...ctis.Finding) map[string]any {
	r.t.Helper()
	return r.scanAs(map[string]any{"ref": "refs/heads/main", "event_name": "push"}, findings...)
}

func (r *secretRig) scanAs(claims map[string]any, findings ...ctis.Finding) map[string]any {
	r.t.Helper()
	r.runs++
	base := map[string]any{"iss": cirun.GitHubIssuer, "aud": r.cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
		"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77", "actor": "dev",
		"run_attempt": "1", "repository_visibility": "private", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
		"sha": fmt.Sprintf("%040d", r.runs), "run_id": fmt.Sprint(r.runs), "jti": shared.NewID().String()}
	for k, v := range claims {
		base[k] = v
	}
	code, ex := r.exchangeWith(r.tenant, r.idp.sign(r.t, base, nil), nil)
	require.Equal(r.t, http.StatusCreated, code, "%v", ex)
	id, tok := ex["run_id"].(string), ex["token"].(string)
	resp, out := r.upload(id, tok, ciReport(noticeRepo, findings...))
	require.Equal(r.t, http.StatusAccepted, resp.StatusCode, "%v", out)
	resp, verdict := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, nil)
	require.Equal(r.t, http.StatusOK, resp.StatusCode, "%v", verdict)
	return verdict
}

// repository is the id of the repository asset, there after the first scan.
func (r *secretRig) repository() string {
	r.t.Helper()
	var id string
	require.NoError(r.t, r.db.QueryRowContext(context.Background(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = $2`,
		r.tenant.String(), noticeRepo).Scan(&id))
	return id
}

func (r *secretRig) team(active bool, members ...shared.ID) shared.ID {
	r.t.Helper()
	id := shared.NewID()
	r.exec(`INSERT INTO groups (id, tenant_id, name, slug, is_active) VALUES ($1, $2, $3, $3, $4)`, id.String(), r.tenant.String(), id.String(), active)
	for _, m := range members {
		r.exec(`INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'member')`, id.String(), m.String())
	}
	return id
}

func (r *secretRig) privateProgram() {
	r.t.Helper()
	program := shared.NewID()
	r.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility) VALUES ($1, $2, 'rt-p', repeat('a', 64), 'private')`,
		program.String(), r.tenant.String())
	r.exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, r.repository())
	r.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		r.tenant.String(), r.repository(), program.String())
}

// told is who has a new-secrets notice, sorted.
func (r *secretRig) told() []string {
	r.t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT audience_id FROM notifications
		WHERE tenant_id = $1 AND notification_type = 'ci_security' AND title LIKE '%new secret%' ORDER BY 1`, r.tenant.String())
	require.NoError(r.t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		require.NoError(r.t, rows.Scan(&id))
		out = append(out, id)
	}
	require.NoError(r.t, rows.Err())
	return out
}

func userIDStrings(people ...shared.ID) []string {
	var out []string
	for _, p := range people {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}

// secrets returns n secrets found on different lines, numbered from first.
func secrets(first, n int) []ctis.Finding {
	var out []ctis.Finding
	for i := first; i < first+n; i++ {
		out = append(out, ciFinding(fmt.Sprintf("Hidden title %d", i), "aws-access-token", "critical", ctis.FindingTypeSecret, "config/hidden.env", i+1))
	}
	return out
}

// Many new secrets make no task and one notice with the count, about the
// repository asset, naming nothing of a secret. A repeated scan makes none,
// and a later one is added to the unread notice.
func TestCINewSecretsMakeOneNotice(t *testing.T) {
	r := newSecretRig(t)
	owner, admin := r.member(roleOwnerID), r.member(roleAdminID)
	r.member("")

	verdict := r.scan(secrets(0, 14)...)
	require.EqualValues(t, 14, verdict["summary"].(map[string]any)["blocking"], "the gate is unchanged: %v", verdict)
	require.Zero(t, r.count(`SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1`, r.tenant.String()), "a scan opens no task")
	require.Equal(t, 14, r.count(`SELECT count(*) FROM findings WHERE tenant_id = $1 AND NOT branch_only`, r.tenant.String()))
	require.Equal(t, userIDStrings(owner, admin), r.told())

	require.Len(t, r.events.got, 1)
	event := r.events.got[0]
	require.Equal(t, "asset", event.AggregateType)
	require.Equal(t, r.repository(), event.AggregateID.String())
	require.Equal(t, "14 new secrets in "+noticeRepo, event.Title)
	sent := strings.ToLower(fmt.Sprintf("%s %s %s %v", event.Title, event.Body, event.URL, event.Metadata))
	var stored string
	require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT lower(string_agg(row_to_json(n)::text, ' ')) FROM notifications n
		WHERE tenant_id = $1`, r.tenant.String()).Scan(&stored))
	for _, leak := range []string{"hidden.env", "hidden title", "aws-access-token", "aws_access", "refs/heads", "dev"} {
		require.NotContains(t, sent, leak)
		if leak != "dev" {
			require.NotContains(t, stored, leak)
		}
	}
	require.Equal(t, 2, r.count(`SELECT count(*) FROM notifications WHERE tenant_id = $1 AND resource_type = 'asset' AND resource_id = $2`,
		r.tenant.String(), r.repository()))

	r.scan(secrets(0, 14)...)
	require.Len(t, r.events.got, 1, "a repeated scan says nothing")
	require.Equal(t, 2, r.count(`SELECT count(*) FROM notifications WHERE tenant_id = $1`, r.tenant.String()))

	r.scan(secrets(0, 15)...)
	require.Len(t, r.events.got, 2)
	require.Equal(t, "1 new secret in "+noticeRepo, r.events.got[1].Title)
	require.Equal(t, 2, r.count(`SELECT count(*) FROM notifications WHERE tenant_id = $1 AND title = $2`,
		r.tenant.String(), "15 new secrets in "+noticeRepo), "added to the unread notice")
	require.Equal(t, 2, r.count(`SELECT count(*) FROM notifications WHERE tenant_id = $1`, r.tenant.String()))
	require.Equal(t, 1, r.auditCount(r.tenant, "ci_run.secrets_found", `"count": 14`))
}

// A first scan of an old repository with hundreds of secrets says it once.
func TestCIHundredsOfSecretsOneNotice(t *testing.T) {
	r := newSecretRig(t)
	owner := r.member(roleOwnerID)
	r.scan(secrets(0, 500)...)
	require.Equal(t, userIDStrings(owner), r.told())
	require.Len(t, r.events.got, 1)
	require.Equal(t, "500 new secrets in "+noticeRepo, r.events.got[0].Title)
	require.Equal(t, 500, r.count(`SELECT count(*) FROM findings WHERE tenant_id = $1 AND NOT branch_only`, r.tenant.String()))
	require.Zero(t, r.count(`SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1`, r.tenant.String()))
}

// The repository's primary owner is told; when nobody behind that ownership
// can receive it, the administrators are.
func TestCINewSecretsGoToTheRepositoryOwner(t *testing.T) {
	type people struct{ orgOwner, admin, a, b shared.ID }
	own := func(r *secretRig, person shared.ID) {
		r.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, r.repository(), person.String())
	}
	ownTeam := func(r *secretRig, team shared.ID) {
		r.exec(`INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`, r.repository(), team.String())
	}
	admins := func(p people) []string { return userIDStrings(p.orgOwner, p.admin) }
	for name, c := range map[string]struct {
		set  func(r *secretRig, p people)
		want func(p people) []string
	}{
		"a person": {func(r *secretRig, p people) { own(r, p.a) }, func(p people) []string { return userIDStrings(p.a) }},
		"a team":   {func(r *secretRig, p people) { ownTeam(r, r.team(true, p.a, p.b)) }, func(p people) []string { return userIDStrings(p.a, p.b) }},
		"nobody":   {func(*secretRig, people) {}, admins},
		"suspended owner": {func(r *secretRig, p people) {
			own(r, p.a)
			r.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, p.a.String())
		}, admins},
		"expired owner": {func(r *secretRig, p people) {
			own(r, p.a)
			r.exec(`UPDATE tenant_members SET expires_at = now() - interval '1 day' WHERE user_id = $1`, p.a.String())
		}, admins},
		"team with an expired member": {func(r *secretRig, p people) {
			ownTeam(r, r.team(true, p.a, p.b))
			r.exec(`UPDATE group_members SET expires_at = now() - interval '1 day' WHERE user_id = $1`, p.a.String())
		}, func(p people) []string { return userIDStrings(p.b) }},
		"team of expired members only": {func(r *secretRig, p people) {
			ownTeam(r, r.team(true, p.a))
			r.exec(`UPDATE group_members SET expires_at = now() - interval '1 day' WHERE user_id = $1`, p.a.String())
		}, admins},
		"empty team":    {func(r *secretRig, _ people) { ownTeam(r, r.team(true)) }, admins},
		"inactive team": {func(r *secretRig, p people) { ownTeam(r, r.team(false, p.a)) }, admins},
		"muted owner": {func(r *secretRig, p people) {
			own(r, p.a)
			r.exec(`INSERT INTO notification_preferences (tenant_id, user_id, in_app_enabled) VALUES ($1, $2, FALSE)`, r.tenant.String(), p.a.String())
		}, admins},
		// The repository belongs to a private program: a team member outside the
		// program may not see it, nor may an administrator; an owner may.
		"team without access to a private repository": {func(r *secretRig, p people) {
			ownTeam(r, r.team(true, p.a))
			r.privateProgram()
		}, func(p people) []string { return userIDStrings(p.orgOwner) }},
	} {
		t.Run(name, func(t *testing.T) {
			r := newSecretRig(t)
			p := people{orgOwner: r.member(roleOwnerID), admin: r.member(roleAdminID), a: r.member(""), b: r.member("")}
			r.scan()
			c.set(r, p)
			r.scan(secrets(0, 2)...)
			require.Equal(t, c.want(p), r.told())
			require.Len(t, r.events.got, 1, "the channels get it either way")
			require.Equal(t, "asset", r.events.got[0].AggregateType)
		})
	}
}

// With nobody to tell, the upload succeeds and the audit log says so.
func TestCINewSecretsWithNobodyToTell(t *testing.T) {
	r := newSecretRig(t)
	r.scan(secrets(0, 3)...)
	require.Empty(t, r.told())
	require.Equal(t, 1, r.auditCount(r.tenant, "ci_run.secrets_found", "nobody"))
}

// A request whose changes are not known to be the repository's own raises
// nothing.
func TestCIRequestOfUnknownOriginSendsNoSecretNotice(t *testing.T) {
	r := newSecretRig(t)
	r.member(roleOwnerID)
	r.scan()
	r.exec(`INSERT INTO repository_branches (repository_id, name, branch_type, is_default, default_source)
		VALUES ($1, 'main', 'main', TRUE, 'provider')
		ON CONFLICT (repository_id, name) DO UPDATE SET is_default = TRUE, default_source = 'provider'`, r.repository())
	r.scanAs(map[string]any{"ref": "refs/pull/5/merge", "base_ref": "main", "event_name": "pull_request"}, secrets(0, 2)...)
	require.Empty(t, r.told())
	require.Empty(t, r.events.got)
}
