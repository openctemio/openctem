package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// docs/specs/ai-permission-names.md: asking for every one of a set of
// permissions answers the same whichever name the holder and the caller use.
func TestRenamedAI_CacheHasAll(t *testing.T) {
	rc := raceRedis(t)
	ctx := context.Background()
	log := logger.NewNop()
	for _, held := range [][]string{{"ai_triage:read", "ai_work:take"}, {"ai:runs:read", "ai:work:assign_own"}} {
		cache, err := accesscontrol.NewPermissionCacheService(rc, &gatedRoleRepo{perms: held},
			accesscontrol.NewPermissionVersionService(rc, log), log)
		if err != nil {
			t.Fatal(err)
		}
		tenantID, userID := uuid.NewString(), uuid.NewString()
		for _, asked := range [][]string{{"ai_triage:read", "ai_work:take"}, {"ai:runs:read", "ai:work:assign_own"}} {
			ok, err := cache.HasAllPermissions(ctx, tenantID, userID, asked...)
			if err != nil || !ok {
				t.Errorf("holding %v, all of %v: %v, %v", held, asked, ok, err)
			}
		}
		ok, err := cache.HasAllPermissions(ctx, tenantID, userID, "ai:runs:read", "ai:access:manage")
		if err != nil || ok {
			t.Errorf("holding %v, a right not held: %v, %v", held, ok, err)
		}
	}
}
