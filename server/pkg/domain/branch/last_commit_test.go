package branch

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestUpdateLastCommit_KeepsWhatAReportLeavesOut(t *testing.T) {
	b, err := NewBranch(shared.NewID(), "uat", TypeOther)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	b.UpdateLastCommit("abc1234", "Fix login", "A Developer", "", first)
	b.UpdateLastCommit("abc1234", "", "", "", first.Add(time.Hour))
	if b.LastCommitAuthor() != "A Developer" || b.LastCommitMessage() != "Fix login" || !b.LastCommitAt().Equal(first) {
		t.Fatalf("the same commit lost %q %q %v", b.LastCommitAuthor(), b.LastCommitMessage(), b.LastCommitAt())
	}
	// Another commit without an author has none: not the previous one's.
	b.UpdateLastCommit("def5678", "", "", "", first.Add(2*time.Hour))
	if b.LastCommitAuthor() != "" || b.LastCommitMessage() != "" || !b.LastCommitAt().Equal(first.Add(2*time.Hour)) {
		t.Fatalf("a new commit shows %q %q %v", b.LastCommitAuthor(), b.LastCommitMessage(), b.LastCommitAt())
	}
	// A prefix of the hash is not the same commit.
	b.UpdateLastCommit("def5678", "Title", "B", "", first)
	b.UpdateLastCommit("def567", "", "", "", first)
	if b.LastCommitAuthor() != "" {
		t.Fatal("a shorter hash counted as the same commit")
	}
}
