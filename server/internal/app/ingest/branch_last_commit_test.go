package ingest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type orderedCommits struct {
	defaultBranchStubRepo
	older bool
	err   error
}

func (o *orderedCommits) OlderCommit(context.Context, shared.ID, string) (bool, error) {
	return o.older, o.err
}

func TestMovesLastCommit(t *testing.T) {
	b, err := branch.NewBranch(shared.NewID(), "uat", branch.TypeOther)
	if err != nil {
		t.Fatal(err)
	}
	b.UpdateLastCommit("abc1234", "", "", "", time.Now())
	for _, c := range []struct {
		name string
		repo branch.Repository
		sha  string
		want bool
	}{
		{"no commit in the report", &orderedCommits{}, "", false},
		{"the same commit", &orderedCommits{}, "abc1234", false},
		{"a newer commit", &orderedCommits{}, "def5678", true},
		{"a commit known to be older", &orderedCommits{older: true}, "def5678", false},
		{"the order cannot be read", &orderedCommits{err: errors.New("down")}, "def5678", true},
		{"no order kept", &defaultBranchStubRepo{}, "def5678", true},
	} {
		p := &FindingProcessor{branchRepo: c.repo, logger: logger.NewNop()}
		if got := p.movesLastCommit(context.Background(), b, c.sha); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
