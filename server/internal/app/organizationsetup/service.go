// Package organizationsetup is the platform setting auth.organization_setup:
// whether the owners of an organization may set up its sign-in themselves.
//
// While nothing is stored they may (a new installation). An installation that
// already had an organization when this shipped has a seeded row that keeps it
// off until an administrator answers the console's one question. A stored value
// that cannot be read is an error, and callers refuse.
//
// Design: docs/specs/organization-sign-in-setup.md.
package organizationsetup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SettingKey is the platform_settings key.
const SettingKey = "auth.organization_setup"

// Admin audit actions: a change of the setting, and the answer that keeps it.
const (
	ActionChanged = "platform.organization_setup_changed"
	ActionKept    = "platform.organization_setup_kept"
)

// SourceDefault is the source while nothing is stored; a stored value has the
// source of its row (console, or migration after an upgrade).
const SourceDefault = "default"

const (
	path  = "/api/v1/admin/settings/organization-setup"
	title = "Owners set up their own sign-in"
)

// Errors of the service.
var (
	// ErrSetByPlatform refuses an organization's own change of its sign-in.
	ErrSetByPlatform = fmt.Errorf("%w: the platform administrator sets this", shared.ErrForbidden)
	ErrNoActor       = errors.New("a change of who sets up sign-in needs an administrator")
)

type stored struct {
	Owners bool `json:"owners"`
	// Asked: an administrator answered the question an upgrade leaves open.
	Asked bool `json:"asked"`
}

// CheckStored is RequireOwnerSetup for a stored value a caller read itself,
// inside its own transaction. A value that cannot be read refuses too.
func CheckStored(value []byte) error {
	var st stored
	if err := json.Unmarshal(value, &st); err != nil {
		return fmt.Errorf("%w: unreadable stored value", ErrSetByPlatform)
	}
	if !st.Owners || !st.Asked {
		return ErrSetByPlatform
	}
	return nil
}

// Settings is what an administrator sees.
type Settings struct {
	// Owners: organization owners may set up their organization's sign-in.
	Owners bool
	// NeedsAnswer: an upgrade left the question open; Owners is then false.
	NeedsAnswer bool
	Source      string
	Version     int
	UpdatedAt   time.Time
	UpdatedBy   *shared.ID
}

// Service answers the setting and changes it.
type Service struct {
	store    *consolesetting.Store[stored]
	recorder *consolesetting.Recorder
}

// NewService creates the service.
func NewService(repo platformsetting.Repository, recorder *consolesetting.Recorder) *Service {
	return &Service{store: consolesetting.NewStore[stored](repo, SettingKey), recorder: recorder}
}

func settings(st stored, m consolesetting.Meta) Settings {
	if !m.Stored {
		return Settings{Owners: true, Source: SourceDefault}
	}
	return Settings{Owners: st.Owners && st.Asked, NeedsAnswer: !st.Asked, Source: m.Source,
		Version: m.Version, UpdatedAt: m.UpdatedAt, UpdatedBy: m.UpdatedBy}
}

// Get returns the setting in force.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	st, m, err := s.store.Get(ctx)
	if err != nil {
		return Settings{}, err
	}
	return settings(st, m), nil
}

func (s *Service) fresh(ctx context.Context) (Settings, error) {
	st, m, err := s.store.Fresh(ctx)
	if err != nil {
		return Settings{}, err
	}
	return settings(st, m), nil
}

// RequireOwnerSetup is nil when an organization's owner may change its sign-in,
// and ErrSetByPlatform when only the platform may. It is asked before a change,
// which is rare, so it reads the stored value: turning the setting off counts at
// once on every replica. Any other error is a refusal too.
func (s *Service) RequireOwnerSetup(ctx context.Context) error {
	if s == nil {
		return ErrSetByPlatform
	}
	got, err := s.fresh(ctx)
	if err != nil {
		return err
	}
	if !got.Owners {
		return ErrSetByPlatform
	}
	return nil
}

// Keep answers the open question with "as it is": nothing opens, so it needs no
// reason and no fresh code. Without an open question it is a version conflict,
// so it never turns off what somebody turned on.
func (s *Service) Keep(ctx context.Context, actor *admin.AdminUser, ip, userAgent string) (Settings, error) {
	if actor == nil {
		return Settings{}, ErrNoActor
	}
	prev, err := s.fresh(ctx)
	if err != nil {
		return Settings{}, err
	}
	if !prev.NeedsAnswer {
		return Settings{}, platformsetting.ErrVersionConflict
	}
	m, err := s.store.Put(ctx, stored{Asked: true}, prev.Version, actor.ID())
	if err != nil {
		return Settings{}, err
	}
	s.recorder.RecordUse(ctx, actor, consolesetting.Change{
		Action: ActionKept, Key: SettingKey, Title: title, Method: "POST", Path: path + "/keep",
		Details: map[string]any{"owners": false},
	}, ip, userAgent)
	return settings(stored{Asked: true}, m), nil
}

// Update turns the setting on or off, which also ends the open question. The
// caller checked the permission and the fresh code. expectedVersion is the
// version read (0: nothing stored).
func (s *Service) Update(ctx context.Context, actor *admin.AdminUser, owners bool, reason string, expectedVersion int, ip, userAgent string) (Settings, error) {
	if actor == nil {
		return Settings{}, ErrNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return Settings{}, err
	}
	prev, err := s.fresh(ctx)
	if err != nil {
		return Settings{}, err
	}
	next := stored{Owners: owners, Asked: true}
	m, err := s.store.Put(ctx, next, expectedVersion, actor.ID())
	if err != nil {
		return Settings{}, err
	}
	s.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionChanged, Key: SettingKey, Title: title, Method: "PUT", Path: path, Reason: reason,
		Critical: true, Notify: true,
		Details: map[string]any{"previous_owners": prev.Owners, "previous_source": prev.Source, "owners": owners},
	}, ip, userAgent)
	return settings(next, m), nil
}
