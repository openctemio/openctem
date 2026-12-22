package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// When a repository turns out to be public, the latest posted run of each of
// its pull requests is queued once more, only to rewrite its comment, however
// old the run is. Another repository's and another organization's runs are not
// touched. Requires DATABASE_URL.
func TestCIRepostAsPublic(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset, asset2, otherAsset := seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, other)
	run := func(tenant, asset shared.ID, pr, visibility, state string, age time.Duration) shared.ID {
		t.Helper()
		_, hash, _ := cirun.NewToken()
		at := time.Now().UTC().Add(-age)
		r := &cirun.Run{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: asset, Provider: cirun.ProviderGitHub, Issuer: "https://issuer",
			Repository: "github.com/acme/api", PullRequest: pr, Visibility: visibility, Status: cirun.StatusRunning, TokenHash: hash,
			TokenExpiresAt: &at, CreatedAt: at, UpdatedAt: at}
		if err := repo.CreateRun(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := repo.SaveVerdict(ctx, tenant, r.ID, cirun.VerdictPass, []byte(`{}`), at, 0, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE ci_runs SET decoration_state = $2 WHERE id = $1`, r.ID.String(), state); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	const day = 24 * time.Hour
	run(tenant, asset, "1", "private", "posted", 9*day)
	last1 := run(tenant, asset, "1", "", "posted", 8*day)
	last2 := run(tenant, asset, "2", "private", "posted", 30*day)
	run(tenant, asset, "3", "private", "skipped", day)
	run(tenant, asset, "", "private", "posted", day)
	run(tenant, asset2, "1", "private", "posted", day)
	run(other, otherAsset, "1", "private", "posted", day)
	now := run(tenant, asset, "4", "public", "posted", 0)

	if n, err := repo.RepostAsPublic(ctx, other, asset, now); err != nil || n != 0 {
		t.Fatalf("another organization queued %d (%v)", n, err)
	}
	if n, err := repo.RepostAsPublic(ctx, tenant, asset, now); err != nil || n != 2 {
		t.Fatalf("queued %d (%v), want 2", n, err)
	}
	if n, err := repo.RepostAsPublic(ctx, tenant, asset, now); err != nil || n != 0 {
		t.Fatalf("queued again: %d (%v)", n, err)
	}
	claimed, err := repo.ClaimDecorations(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID]bool{}
	for _, r := range claimed {
		if r.TenantID != tenant && r.TenantID != other {
			continue
		}
		if !r.Repost || r.Visibility != "public" {
			t.Fatalf("claimed %+v, want a repost of a public repository", r.ID)
		}
		got[r.ID] = true
	}
	if len(got) != 2 || !got[last1] || !got[last2] {
		t.Fatalf("claimed %v, want the latest run of pull requests 1 and 2", got)
	}
	if err := repo.FinishDecoration(ctx, tenant, last1, 1, cirun.DecorationPosted, ""); err != nil {
		t.Fatal(err)
	}
	r, err := repo.GetRun(ctx, tenant, last1)
	if err != nil || r.Repost {
		t.Fatalf("still a repost after it was posted: %v (%v)", r.Repost, err)
	}

	// Hundreds of pull requests: a batch per post, the newest first, each once.
	busy := seedTestAsset(ctx, t, db, tenant)
	newest := shared.ID{}
	for i := range 45 {
		id := run(tenant, busy, strconv.Itoa(i+1), "private", "posted", time.Duration(i+1)*time.Hour)
		if i == 0 {
			newest = id
		}
	}
	for i, want := range []int{20, 20, 5, 0} {
		if n, err := repo.RepostAsPublic(ctx, tenant, busy, now); err != nil || n != want {
			t.Fatalf("post %d queued %d (%v), want %d", i+1, n, err, want)
		}
		if i == 0 {
			if r, err := repo.GetRun(ctx, tenant, newest); err != nil || !r.Repost {
				t.Fatalf("the newest pull request is not in the first batch (%v)", err)
			}
		}
	}
}
