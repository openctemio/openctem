package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// oneGroupStore holds one group and answers like the tenant-scoped read of
// the database.
type oneGroupStore struct {
	assetgroup.Repository
	group *assetgroup.AssetGroup
}

func (s oneGroupStore) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*assetgroup.AssetGroup, error) {
	if s.group.ID() != id || s.group.TenantID() != tenantID {
		return nil, shared.ErrNotFound
	}
	return s.group, nil
}

// SECURITY: a group of another organization is answered exactly like an id
// that does not exist, and neither the answer nor the log says anything of
// the other organization. Each refusal leaves one warning.
func TestRequireReadableGroup_ForeignGroupIsAnUnknownGroup(t *testing.T) {
	owner, caller, user := shared.NewID(), shared.NewID(), shared.NewID()
	group, err := assetgroup.NewAssetGroupWithTenant(owner, "their payment servers", assetgroup.EnvironmentProduction, assetgroup.CriticalityHigh)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), logger.ContextKeyUserID, user.String())

	refuse := func(id shared.ID) (string, map[string]any) {
		t.Helper()
		var out bytes.Buffer
		s := &Service{
			assetGroupRepo: oneGroupStore{group: group},
			logger:         logger.New(logger.Config{Level: "debug", Format: "json", Output: &out}),
		}
		got := s.RequireReadableGroup(ctx, caller, id)
		if !errors.Is(got, shared.ErrNotFound) {
			t.Fatalf("err = %v, want not found", got)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("%d log lines, want 1: %s", len(lines), out.String())
		}
		for _, theirs := range []string{owner.String(), group.Name()} {
			if strings.Contains(got.Error()+out.String(), theirs) {
				t.Errorf("%q of the other organization is in the answer or the log", theirs)
			}
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"level": "WARN", "msg": "asset group not found in this organization",
			"tenant_id": caller.String(), "asset_group_id": id.String(), "user_id": user.String(),
		}
		for k, v := range want {
			if line[k] != v {
				t.Errorf("log %s = %v, want %v", k, line[k], v)
			}
		}
		return got.Error(), line
	}

	foreign, foreignLog := refuse(group.ID())
	unknown, unknownLog := refuse(shared.NewID())
	if foreign != unknown {
		t.Errorf("a foreign group answers %q, an unknown one %q", foreign, unknown)
	}
	if len(foreignLog) != len(unknownLog) {
		t.Errorf("the log tells them apart: %v and %v", foreignLog, unknownLog)
	}

	var out bytes.Buffer
	own := &Service{assetGroupRepo: oneGroupStore{group: group}, logger: logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})}
	if err := own.RequireReadableGroup(ctx, owner, group.ID()); err != nil || out.Len() != 0 {
		t.Errorf("the organization's own group: err = %v, log %q", err, out.String())
	}
}
