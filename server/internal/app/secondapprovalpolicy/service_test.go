package secondapprovalpolicy

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func newSvc() (*Service, *cst.Repo, *cst.Audit, *cst.Notifier) {
	repo, audit, n := cst.NewRepo(), &cst.Audit{}, &cst.Notifier{}
	return NewService(repo, cst.Recorder(audit, n), logger.NewNop()), repo, audit, n
}

// Nothing stored is off; a stored value applies at once, is audited critical
// and told to the administrators; a stale version is refused.
func TestDefaultOffAndChange(t *testing.T) {
	ctx := context.Background()
	svc, _, audit, n := newSvc()
	if svc.Required(ctx) {
		t.Fatal("nothing stored must be off")
	}
	if v, err := svc.Get(ctx); err != nil || v.Enabled || v.Source != SourceDefault {
		t.Fatalf("default %+v %v", v, err)
	}
	v, err := svc.Update(ctx, cst.SuperAdmin(t), true, "two owners now", 0, "", "")
	if err != nil || !v.Enabled || v.Source != SourceConsole || v.Version != 1 {
		t.Fatalf("on: %+v %v", v, err)
	}
	if !svc.Required(ctx) {
		t.Fatal("the stored value must apply at once")
	}
	if len(audit.Entries) != 1 || audit.Entries[0].Action != ActionChanged || n.Count() != 1 {
		t.Fatalf("audit %d notices %d", len(audit.Entries), n.Count())
	}
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), false, "x", 0, "", ""); !errors.Is(err, platformsetting.ErrVersionConflict) {
		t.Fatalf("a stale version must be refused: %v", err)
	}
	if v, err := svc.Update(ctx, cst.SuperAdmin(t), false, "x", 1, "", ""); err != nil || v.Enabled || svc.Required(ctx) {
		t.Fatalf("off: %+v %v", v, err)
	}
}

func TestUpdateRefusals(t *testing.T) {
	ctx := context.Background()
	svc, repo, _, _ := newSvc()
	if _, err := svc.Update(ctx, nil, true, "r", 0, "", ""); !errors.Is(err, ErrNoActor) {
		t.Fatalf("no actor: %v", err)
	}
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), true, "  ", 0, "", ""); !errors.Is(err, consolesetting.ErrReasonRequired) {
		t.Fatalf("no reason: %v", err)
	}
	if repo.Raw(SettingKey) != "" {
		t.Fatal("a refused change stored something")
	}
}

type failingRepo struct{ platformsetting.Repository }

func (failingRepo) Get(context.Context, string) (platformsetting.State, error) {
	return platformsetting.State{}, errors.New("database down")
}

// An unreadable or undecodable setting asks for the approval (fail closed),
// and a broken stored value can still be replaced.
func TestUnreadableAsks(t *testing.T) {
	ctx := context.Background()
	broken := NewService(failingRepo{}, cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	if !broken.Required(ctx) {
		t.Fatal("an unreadable store must ask")
	}
	svc, repo, _, _ := newSvc()
	repo.Rows[SettingKey] = platformsetting.State{Value: []byte(`"not an object"`), Version: 3}
	if !svc.Required(ctx) {
		t.Fatal("an undecodable value must ask")
	}
	if v, err := svc.Update(ctx, cst.SuperAdmin(t), false, "repair", 3, "", ""); err != nil || v.Enabled {
		t.Fatalf("replace: %+v %v", v, err)
	}
	if svc.Required(ctx) {
		t.Fatal("the replaced value must apply")
	}
	var none *Service
	if !none.Required(ctx) {
		t.Fatal("no service must ask")
	}
}

// Required reads the store, not the cache: a change made elsewhere applies.
func TestRequiredIgnoresCache(t *testing.T) {
	ctx := context.Background()
	svc, repo, _, _ := newSvc()
	if _, err := svc.Get(ctx); err != nil { // warms the cache with "off"
		t.Fatal(err)
	}
	repo.Rows[SettingKey] = platformsetting.State{Value: []byte(`{"enabled":true}`), Version: 1}
	if !svc.Required(ctx) {
		t.Fatal("a value stored by another replica must apply at once")
	}
}
