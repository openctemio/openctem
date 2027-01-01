package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/accessreview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func reviewRow(reviewID, userID shared.ID) accessreview.Item {
	return accessreview.Item{
		ReviewID: reviewID, SubjectID: userID, MemberID: shared.NewID(), Kind: accessreview.KindKey,
		Name: "Jane Doe", Email: "jane@review.test", Version: "v1", Decision: accessreview.DecisionPending,
	}
}

func openReview(ctx context.Context, t *testing.T, repo *AccessReviewRepository, tenant shared.ID) *accessreview.Review {
	t.Helper()
	rev := &accessreview.Review{ID: shared.NewID(), TenantID: tenant, Status: accessreview.StatusOpen, StartedAt: time.Now()}
	if err := repo.Create(ctx, rev); err != nil {
		t.Fatal(err)
	}
	return rev
}

func finishReview(ctx context.Context, t *testing.T, repo accessreview.Repository, rev *accessreview.Review) {
	t.Helper()
	now := time.Now()
	rev.FinishedAt, rev.ResultHash = &now, "h"
	if err := repo.Finish(ctx, rev); err != nil {
		t.Fatal(err)
	}
}

func reviewRows(ctx context.Context, t *testing.T, repo *AccessReviewRepository, rev *accessreview.Review) int {
	t.Helper()
	items, err := repo.Items(ctx, rev.TenantID, rev.ID, accessreview.ItemQuery{})
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

// A page reads the review as open and adds rows afterwards. If the review is
// finished in between, the frozen result must not get another row.
func TestAccessReview_FinishedReviewTakesNoRows(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewAccessReviewRepository(&DB{DB: db})

	rev := openReview(ctx, t, repo, seedTestTenant(ctx, t, db))
	finishReview(ctx, t, repo, rev)
	if err := repo.AddItems(ctx, rev.TenantID, []accessreview.Item{reviewRow(rev.ID, shared.NewID())}); err != nil {
		t.Fatal(err)
	}
	if n := reviewRows(ctx, t, repo, rev); n != 0 {
		t.Errorf("a finished review got %d rows", n)
	}

	// The finish holds the review while the rows are added.
	rev = openReview(ctx, t, repo, seedTestTenant(ctx, t, db))
	added := make(chan error, 1)
	if err := repo.InTx(ctx, func(tx accessreview.Repository) error {
		if _, err := tx.Open(ctx, rev.TenantID, true); err != nil {
			return err
		}
		go func() {
			added <- repo.AddItems(ctx, rev.TenantID, []accessreview.Item{reviewRow(rev.ID, shared.NewID())})
		}()
		select {
		case err := <-added:
			t.Errorf("rows were added while the review was being finished (%v)", err)
			added <- err
		case <-time.After(500 * time.Millisecond):
		}
		finishReview(ctx, t, tx, rev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	if n := reviewRows(ctx, t, repo, rev); n != 0 {
		t.Errorf("a review finished meanwhile got %d rows", n)
	}
}

// Deleting an account clears the name and address every organization's
// reviews copied.
func TestAccessReview_AccountDeletionClearsCopies(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewAccessReviewRepository(&DB{DB: db})
	person := seedGroupsUser(ctx, t, db, "review.test")

	var reviews []*accessreview.Review
	for range 2 {
		rev := openReview(ctx, t, repo, seedTestTenant(ctx, t, db))
		addTenantMember(ctx, t, db, rev.TenantID, person)
		item := reviewRow(rev.ID, person)
		item.UserID, item.Kind = &person, accessreview.KindPerson
		var member string
		if err := db.QueryRowContext(ctx, `SELECT id FROM tenant_members WHERE tenant_id = $1 AND user_id = $2`,
			rev.TenantID.String(), person.String()).Scan(&member); err != nil {
			t.Fatal(err)
		}
		item.MemberID = shared.MustIDFromString(member)
		if err := repo.AddItems(ctx, rev.TenantID, []accessreview.Item{item}); err != nil {
			t.Fatal(err)
		}
		reviews = append(reviews, rev)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO account_deletions (user_id, erase_after, claimed_at)
		VALUES ($1, now(), now())`, person.String()); err != nil {
		t.Fatal(err)
	}
	if err := NewAccountDeletionRepository(&DB{DB: db}).EraseAccount(ctx, person, "Deleted user"); err != nil {
		t.Fatal(err)
	}
	for _, rev := range reviews {
		items, err := repo.Items(ctx, rev.TenantID, rev.ID, accessreview.ItemQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || items[0].Name != "Deleted user" || items[0].Email != "" {
			t.Errorf("rows after the deletion = %+v", items)
		}
	}
}
