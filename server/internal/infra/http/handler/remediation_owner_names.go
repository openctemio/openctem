package handler

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// OwnerNamer names who works on a task or a campaign
// (*postgres.ScopeActorRepository). Whoever may read the record may know who
// does its work: a display name only, and none for a person who is not a
// member.
type OwnerNamer interface {
	MemberNamer
	GroupNames(ctx context.Context, tenantID shared.ID, groupIDs []string) (map[string]string, error)
}

// ownerNames reads the names of these people and teams. A failed lookup
// leaves them unnamed (the ids still say there is an owner).
func ownerNames(ctx context.Context, n OwnerNamer, log *logger.Logger, tenantID string, users, teams []string) (map[string]string, map[string]string) {
	tid, err := shared.IDFromString(tenantID)
	if n == nil || err != nil {
		return nil, nil
	}
	people, err := n.MemberNames(ctx, tid, users)
	if err != nil {
		log.Warn("owner names left out", "error", logger.SanitizeError(err))
	}
	for id, name := range people {
		people[id] = vulnerability.ShownPersonName(name)
	}
	groups, err := n.GroupNames(ctx, tid, teams)
	if err != nil {
		log.Warn("team names left out", "error", logger.SanitizeError(err))
	}
	return people, groups
}
