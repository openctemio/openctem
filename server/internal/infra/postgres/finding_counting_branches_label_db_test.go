package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// A full scan of a branch sent with an API key marks what it no longer reports
// as fixed on that branch, like one sent by a person.
func TestBranchSweep_WithAnAPIKeyMarksTheStaleOccurrences(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	b := f.countingBranches(t)
	_, earlier := f.run(t, f.scan, "completed", f.repoAsset)
	_, scan := f.run(t, f.scan, "completed", f.repoAsset)
	gone := f.finding(t, f.repoAsset, "nuclei", earlier, &b.main)
	seen := f.finding(t, f.repoAsset, "nuclei", scan, &b.main)
	f.occurrence(t, gone, b.main, "open", earlier)
	f.occurrence(t, seen, b.main, "open", scan)

	key := vialabel.With(context.Background(), vialabel.APIKey(f.tenant, nil, shared.NewID().String(), "nightly import"))
	if n, err := repo.AutoResolveStaleBranchOccurrences(key, f.tenant, b.main, "nuclei", scan); err != nil || n != 1 {
		t.Errorf("the sweep marked %d occurrences (%v), want 1", n, err)
	}
	if st := f.occurrenceStatus(t, gone, b.main); st != "auto_fixed" {
		t.Errorf("the occurrence the scan no longer reports is %s, want auto_fixed", st)
	}
	if st := f.occurrenceStatus(t, seen, b.main); st != "open" {
		t.Errorf("the occurrence the scan reports is %s, want open", st)
	}
}
