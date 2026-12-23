// Package secondapprovalpolicy is the installation setting that adds two
// acts to the second approval of another platform owner: opening private
// network ranges and giving a platform role.
//
// The setting ships off. While it is off (nothing stored), those two acts run
// on one owner's confirmation, are audited and told to the other
// administrators; every other protected act is unaffected and always asks.
// An unreadable setting counts as on (fail closed).
//
// A change is made by a platform owner with a fresh step-up and a reason,
// audited critical and told to every administrator. Turning it on needs
// another platform owner who can approve; turning it off is itself a
// protected act (admin.ApprovalSecondApprovalOff).
//
// Design: docs/architecture/platform-console.md.
package secondapprovalpolicy

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SettingKey is the platform_settings key.
const SettingKey = "security.second_approval"

// ActionChanged is the admin audit action of a change.
const ActionChanged = "platform.second_approval_changed"

// Path is the route of the setting.
const Path = "/api/v1/admin/settings/second-approval"

// Sources of the value.
const (
	SourceConsole = "console"
	SourceDefault = "default"
)

// ErrNoActor refuses a change without an administrator.
var ErrNoActor = errors.New("a second approval setting change needs an administrator")

type stored struct {
	Enabled bool `json:"enabled"`
}

// Settings is what an administrator sees.
type Settings struct {
	// Enabled: private network ranges and platform roles ask for a second
	// approval.
	Enabled   bool
	Source    string
	Version   int
	UpdatedAt time.Time
	UpdatedBy *shared.ID
}

// Service answers the setting and changes it.
type Service struct {
	store    *consolesetting.Store[stored]
	recorder *consolesetting.Recorder
	log      *logger.Logger
}

// NewService creates the service.
func NewService(repo platformsetting.Repository, recorder *consolesetting.Recorder, log *logger.Logger) *Service {
	return &Service{store: consolesetting.NewStore[stored](repo, SettingKey), recorder: recorder, log: log}
}

// Get returns the setting and where it comes from.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	return s.read(ctx, false)
}

func (s *Service) read(ctx context.Context, fresh bool) (Settings, error) {
	get := s.store.Get
	if fresh {
		get = s.store.Fresh
	}
	st, m, err := get(ctx)
	if err != nil {
		return Settings{}, err
	}
	out := Settings{Source: SourceDefault}
	if m.Stored {
		out.Enabled, out.Source = st.Enabled, SourceConsole
		out.Version, out.UpdatedAt, out.UpdatedBy = m.Version, m.UpdatedAt, m.UpdatedBy
	}
	return out, nil
}

// Required reports whether opening a private range and giving a platform role
// ask for a second approval. It reads the store, not the cache, so a change
// made on another replica applies at once. An unreadable setting answers true.
func (s *Service) Required(ctx context.Context) bool {
	if s == nil {
		return true
	}
	v, err := s.read(ctx, true)
	if err != nil {
		if s.log != nil {
			s.log.Warn(SettingKey+" unreadable; the second approval is asked", "error", logger.SanitizeError(err))
		}
		return true
	}
	return v.Enabled
}

// Update stores the setting. The caller checked the permission, the fresh
// step-up and, for turning it off, the second approval; for turning it on,
// that another owner can approve. expectedVersion is the version read (0:
// nothing stored).
func (s *Service) Update(ctx context.Context, actor *admin.AdminUser, enabled bool, reason string, expectedVersion int, ip, userAgent string) (Settings, error) {
	if actor == nil {
		return Settings{}, ErrNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return Settings{}, err
	}
	prev, err := s.Get(ctx)
	if err != nil {
		// A broken stored value must still be replaceable.
		prev = Settings{Source: "unreadable"}
	}
	if _, err := s.store.Put(ctx, stored{Enabled: enabled}, expectedVersion, actor.ID()); err != nil {
		return Settings{}, err
	}
	s.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionChanged, Key: SettingKey, Title: "Second approval of private networks and platform roles",
		Method: "PUT", Path: Path, Reason: reason, Critical: true, Notify: true,
		Details: map[string]any{"previous_enabled": prev.Enabled, "previous_source": prev.Source, "enabled": enabled},
	}, ip, userAgent)
	return s.Get(ctx)
}
