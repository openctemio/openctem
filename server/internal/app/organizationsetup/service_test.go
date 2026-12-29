package organizationsetup

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func newSvc(repo platformsetting.Repository) (*Service, *cst.Audit) {
	audit := &cst.Audit{}
	return NewService(repo, cst.Recorder(audit, &cst.Notifier{})), audit
}

func seeded(value, source string) *cst.Repo {
	repo := cst.NewRepo()
	repo.Rows[SettingKey] = platformsetting.State{Value: json.RawMessage(value), Version: 1, Source: source}
	return repo
}

// upgraded is the row the migration leaves on an installation in use.
func upgraded() *cst.Repo {
	return seeded(`{"owners": false, "asked": false}`, platformsetting.SourceMigration)
}

func TestOwnerSetup_DefaultsAndTheOneQuestion(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		repo           *cst.Repo
		owners, needed bool
	}{
		"new installation":   {cst.NewRepo(), true, false},
		"after an upgrade":   {upgraded(), false, true},
		"answered: keep":     {seeded(`{"owners": false, "asked": true}`, platformsetting.SourceConsole), false, false},
		"answered: allow":    {seeded(`{"owners": true, "asked": true}`, platformsetting.SourceConsole), true, false},
		"a key is missing":   {seeded(`{}`, platformsetting.SourceConsole), false, true},
		"on but never asked": {seeded(`{"owners": true, "asked": false}`, platformsetting.SourceMigration), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newSvc(tc.repo)
			for range 2 { // reading does not end the question
				got, err := svc.Get(ctx)
				if err != nil || got.Owners != tc.owners || got.NeedsAnswer != tc.needed {
					t.Fatalf("%+v %v, want owners %v, needs an answer %v", got, err, tc.owners, tc.needed)
				}
			}
			err := svc.RequireOwnerSetup(ctx)
			if tc.owners && err != nil {
				t.Errorf("refused: %v", err)
			}
			if !tc.owners && !errors.Is(err, ErrSetByPlatform) {
				t.Errorf("got %v, want ErrSetByPlatform", err)
			}
		})
	}
}

// Keeping it needs no reason and changes nothing but the open question; who
// answered is recorded, and the switch can still be turned on later.
func TestOwnerSetup_KeepAsItIs(t *testing.T) {
	ctx := context.Background()
	svc, audit := newSvc(upgraded())
	if _, err := svc.Keep(ctx, nil, "", ""); !errors.Is(err, ErrNoActor) {
		t.Fatalf("no administrator: %v", err)
	}
	got, err := svc.Keep(ctx, cst.SuperAdmin(t), "192.0.2.1", "ua")
	if err != nil || got.Owners || got.NeedsAnswer || got.Version != 2 || got.UpdatedBy == nil || got.UpdatedAt.IsZero() {
		t.Fatalf("%+v %v", got, err)
	}
	if len(audit.Entries) != 1 || audit.Entries[0].Action != ActionKept || audit.Entries[0].AdminID == nil {
		t.Fatalf("audit entries %+v", audit.Entries)
	}
	if _, err := svc.Keep(ctx, cst.SuperAdmin(t), "", ""); !errors.Is(err, platformsetting.ErrVersionConflict) {
		t.Errorf("answered twice: %v", err)
	}
	if got, err := svc.Update(ctx, cst.SuperAdmin(t), true, "they asked", 2, "", ""); err != nil || !got.Owners {
		t.Errorf("changed later: %+v %v", got, err)
	}
	// It never turns off what is on: there is no question to answer.
	for name, repo := range map[string]*cst.Repo{"new": cst.NewRepo(), "on": seeded(`{"owners": true, "asked": true}`, platformsetting.SourceConsole)} {
		svc, _ := newSvc(repo)
		if _, err := svc.Keep(ctx, cst.SuperAdmin(t), "", ""); !errors.Is(err, platformsetting.ErrVersionConflict) {
			t.Errorf("%s: %v", name, err)
		}
		if err := svc.RequireOwnerSetup(ctx); err != nil {
			t.Errorf("%s: turned off: %v", name, err)
		}
	}
}

func TestOwnerSetup_ChangingEndsTheQuestion(t *testing.T) {
	ctx := context.Background()
	for _, owners := range []bool{false, true} {
		svc, audit := newSvc(upgraded())
		got, err := svc.Update(ctx, cst.SuperAdmin(t), owners, "asked our customers", 1, "192.0.2.1", "ua")
		if err != nil || got.Owners != owners || got.NeedsAnswer || got.Version != 2 {
			t.Fatalf("answer %v: %+v %v", owners, got, err)
		}
		if err := svc.RequireOwnerSetup(ctx); (err == nil) != owners {
			t.Errorf("answer %v: %v", owners, err)
		}
		if len(audit.Entries) != 1 || audit.Entries[0].Action != ActionChanged {
			t.Fatalf("audit entries %+v", audit.Entries)
		}
	}
}

func TestOwnerSetup_ChangeIsGuarded(t *testing.T) {
	ctx := context.Background()
	repo := upgraded()
	svc, audit := newSvc(repo)
	before := repo.Raw(SettingKey)
	if _, err := svc.Update(ctx, nil, true, "r", 1, "", ""); !errors.Is(err, ErrNoActor) {
		t.Errorf("no administrator: %v", err)
	}
	for _, reason := range []string{"", "  ", "two\nlines"} {
		if _, err := svc.Update(ctx, cst.SuperAdmin(t), true, reason, 1, "", ""); !errors.Is(err, consolesetting.ErrReasonRequired) {
			t.Errorf("reason %q: %v", reason, err)
		}
	}
	for _, version := range []int{0, 2} {
		if _, err := svc.Update(ctx, cst.SuperAdmin(t), true, "r", version, "", ""); !errors.Is(err, platformsetting.ErrVersionConflict) {
			t.Errorf("version %d: %v", version, err)
		}
	}
	if repo.Raw(SettingKey) != before || len(audit.Entries) != 0 {
		t.Error("a refused change left something behind")
	}
}

type brokenRepo struct{ platformsetting.Repository }

func (brokenRepo) Get(context.Context, string) (platformsetting.State, error) {
	return platformsetting.State{}, errors.New("no database")
}

// What cannot be read never opens anything, and is not told apart from a
// deliberate "off" by mistake: the caller gets the cause.
func TestOwnerSetup_UnreadableIsNo(t *testing.T) {
	ctx := context.Background()
	for name, repo := range map[string]platformsetting.Repository{
		"no database":     brokenRepo{cst.NewRepo()},
		"not an object":   seeded(`"yes"`, platformsetting.SourceConsole),
		"not a yes or no": seeded(`{"owners": "yes", "asked": true}`, platformsetting.SourceConsole),
	} {
		svc, _ := newSvc(repo)
		if err := svc.RequireOwnerSetup(ctx); err == nil || errors.Is(err, ErrSetByPlatform) {
			t.Errorf("%s: %v, want the read error", name, err)
		}
	}
	var none *Service
	if err := none.RequireOwnerSetup(ctx); !errors.Is(err, ErrSetByPlatform) {
		t.Errorf("not wired: %v, want ErrSetByPlatform", err)
	}
	if !errors.Is(ErrSetByPlatform, shared.ErrForbidden) {
		t.Error("ErrSetByPlatform is not a refusal")
	}
}
