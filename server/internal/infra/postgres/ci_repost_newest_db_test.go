package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Rewriting the comments of a public repository never puts an older run's
// verdict over a newer one's. Requires DATABASE_URL.
func TestCIRepostAsPublicNewestRun(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)

	type seed struct {
		pr, visibility, state string
		pipeline              int
		age                   time.Duration
	}
	const stale = 30 * time.Hour // no longer posted
	for _, provider := range []cirun.Provider{cirun.ProviderGitHub, cirun.ProviderGitLab} {
		for _, tc := range []struct {
			name string
			runs []seed // the first one is being posted
			want []int  // indexes of the runs queued
		}{
			{"an older run of the pull request being posted", []seed{
				{"1", "public", "posting", 0, 0}, {"1", "private", "posted", 0, time.Hour}}, nil},
			{"its token still said private", []seed{
				{"1", "private", "posting", 0, 0}, {"1", "private", "posted", 0, time.Hour}}, nil},
			{"another pipeline of the pull request has a comment of its own", []seed{
				{"1", "public", "posting", 0, 0}, {"1", "private", "posted", 1, time.Hour}}, []int{1}},
			{"the newest run is public already", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "public", "posted", 0, time.Hour}, {"1", "private", "posted", 0, 2 * time.Hour}}, nil},
			{"the newest run is not public", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "private", "posted", 0, time.Hour}, {"1", "public", "posted", 0, 2 * time.Hour}}, []int{1}},
			{"a newer run waits to be posted", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "private", "pending", 0, time.Hour}, {"1", "private", "posted", 0, 2 * time.Hour}}, nil},
			{"a newer run is being posted", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "private", "posting", 0, time.Hour}, {"1", "private", "posted", 0, 2 * time.Hour}}, nil},
			{"a newer run was skipped", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "private", "skipped", 0, time.Hour}, {"1", "private", "posted", 0, 2 * time.Hour}}, []int{2}},
			{"a newer run failed to post", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "public", "failed", 0, time.Hour}, {"1", "private", "posted", 0, 2 * time.Hour}}, []int{2}},
			{"a newer run waited too long and is never posted", []seed{
				{"9", "public", "posting", 0, 0}, {"1", "private", "pending", 0, stale}, {"1", "private", "posted", 0, 2 * stale}}, []int{2}},
		} {
			t.Run(string(provider)+"/"+tc.name, func(t *testing.T) {
				asset := seedTestAsset(ctx, t, db, tenant)
				pipelines := []shared.ID{shared.NewID(), shared.NewID()}
				for i, p := range pipelines {
					if _, err := db.ExecContext(ctx, `INSERT INTO ci_pipelines (id, tenant_id, provider, issuer, external_repo_id,
						workflow_path, repository_asset_id) VALUES ($1, $2, $3, 'https://issuer', $4, $5, $6)`,
						p.String(), tenant.String(), string(provider), asset.String(), strconv.Itoa(i)+".yml", asset.String()); err != nil {
						t.Fatal(err)
					}
				}
				ids := make([]shared.ID, len(tc.runs))
				for i, s := range tc.runs {
					_, hash, _ := cirun.NewToken()
					at := time.Now().UTC().Add(-s.age)
					r := &cirun.Run{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: asset, Provider: provider, Issuer: "https://issuer",
						Repository: "example.com/acme/api", PullRequest: s.pr, PipelineID: &pipelines[s.pipeline], Visibility: s.visibility,
						Status: cirun.StatusRunning, TokenHash: hash, TokenExpiresAt: &at, CreatedAt: at, UpdatedAt: at}
					if err := repo.CreateRun(ctx, r); err != nil {
						t.Fatal(err)
					}
					if err := repo.SaveVerdict(ctx, tenant, r.ID, cirun.VerdictPass, []byte(`{}`), at, 0, nil); err != nil {
						t.Fatal(err)
					}
					if _, err := db.ExecContext(ctx, `UPDATE ci_runs SET decoration_state = $2, evaluated_at = $3, verdict_revised_at = NULL,
						decoration_updated_at = NOW() WHERE id = $1`, r.ID.String(), s.state, at); err != nil {
						t.Fatal(err)
					}
					ids[i] = r.ID
				}
				n, err := repo.RepostAsPublic(ctx, tenant, asset, ids[0])
				if err != nil || n != len(tc.want) {
					t.Fatalf("queued %d (%v), want %d", n, err, len(tc.want))
				}
				for i, id := range ids {
					want := false
					for _, w := range tc.want {
						want = want || w == i
					}
					if r, err := repo.GetRun(ctx, tenant, id); err != nil || r.Repost != want {
						t.Errorf("run %d queued = %v (%v), want %v", i, r.Repost, err, want)
					}
				}
				if n, err := repo.RepostAsPublic(ctx, tenant, asset, ids[0]); err != nil || n != 0 {
					t.Fatalf("queued again: %d (%v)", n, err)
				}
			})
		}
	}
}

// What wrote a pull request's comment after a run: another pull request's,
// pipeline's, repository's or organization's run does not count.
func TestCINewerCommentState(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset, asset2, otherAsset := seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, other)
	add := func(tenant, asset shared.ID, pr, state string, age time.Duration) *cirun.Run {
		t.Helper()
		_, hash, _ := cirun.NewToken()
		at := time.Now().UTC().Add(-age)
		r := &cirun.Run{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: asset, Provider: cirun.ProviderGitHub, Issuer: "https://issuer",
			Repository: "github.com/acme/api", PullRequest: pr, Status: cirun.StatusRunning, TokenHash: hash, TokenExpiresAt: &at, CreatedAt: at, UpdatedAt: at}
		if err := repo.CreateRun(ctx, r); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE ci_runs SET decoration_state = $2, decoration_updated_at = NOW() WHERE id = $1`, r.ID.String(), state); err != nil {
			t.Fatal(err)
		}
		return r
	}
	old := add(tenant, asset, "1", "posting", 5*time.Hour)
	check := func(step, want string) {
		t.Helper()
		if got, err := repo.NewerCommentState(ctx, old); err != nil || got != want {
			t.Fatalf("%s: %q (%v), want %q", step, got, err, want)
		}
	}
	add(tenant, asset, "1", "posted", 6*time.Hour)
	add(tenant, asset, "1", "skipped", time.Hour)
	add(tenant, asset, "1", "failed", time.Hour)
	add(tenant, asset, "1", "pending", time.Hour)
	add(tenant, asset, "2", "posted", time.Hour)
	add(tenant, asset2, "1", "posted", time.Hour)
	add(other, otherAsset, "1", "posted", time.Hour)
	check("no newer comment", "")
	add(tenant, asset, "1", "posting", 2*time.Hour)
	check("a newer run is being posted", cirun.DecorationPosting)
	add(tenant, asset, "1", "posted", 3*time.Hour)
	check("a newer run was posted", cirun.DecorationPosted)
}
