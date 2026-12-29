package platformai

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The platform's model marked as internal
// (docs/specs/ai-internal-platform-model.md).
//
// Security model:
//   - The mark sends nothing. It lets each organization decide for itself to
//     send this model real data; that choice names the mark's id.
//   - A mark has a random id of its own and belongs to one provider and
//     address and model. Another address or model, or removing the mark, ends it, and with it
//     every organization's choice, without a write in any organization.
//   - Whoever is about to send real data gets address and mark from one fresh
//     read (InternalPlatform), never from the cache.

// Admin audit actions of the mark.
const (
	ActionInternalMarked  = "platform.ai_internal_marked"
	ActionInternalRemoved = "platform.ai_internal_removed"
)

// detailBaseURL is the audit detail that holds the address (the audit log keeps
// its scheme and host).
const detailBaseURL = "base_url"

// maxRunBy bounds the name organizations read.
const maxRunBy = 120

// ErrNotInternal: a named hosted provider, or no provider, cannot be marked.
var ErrNotInternal = fmt.Errorf("%w: only a server at an own address set here can be marked as internal", ErrInvalid)

type internalMark struct {
	ID       string    `json:"id"`
	RunBy    string    `json:"run_by"`
	MarkedAt time.Time `json:"marked_at"`
	MarkedBy shared.ID `json:"marked_by"`
}

// InternalMark is the mark as an administrator sees it.
type InternalMark struct {
	RunBy    string
	MarkedAt time.Time
	MarkedBy *shared.ID
}

func (m *internalMark) view() *InternalMark {
	if m == nil {
		return nil
	}
	by := m.MarkedBy
	return &InternalMark{RunBy: m.RunBy, MarkedAt: m.MarkedAt, MarkedBy: &by}
}

// origin is the scheme and host of an address, for a notice: its path can hold
// a credential, so the audit log keeps no more either.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "address hidden"
	}
	return u.Scheme + "://" + u.Host
}

func (st stored) mayBeInternal() bool {
	return llm.OwnAddress(st.Provider) && st.BaseURL != ""
}

// keepMark carries the mark over to a changed configuration while destination
// and model stay the same, and ends it otherwise.
func (st *stored) keepMark(prev stored, now time.Time) {
	st.Moves = prev.Moves
	if st.Provider != prev.Provider || st.BaseURL != prev.BaseURL || st.Model != prev.Model {
		st.Moves++
	}
	st.Internal, st.InternalEndedAt = prev.Internal, prev.InternalEndedAt
	if prev.Internal != nil && (!prev.sameDestination(*st) || st.Model != prev.Model) {
		st.endMark(now)
	}
}

func (st *stored) endMark(now time.Time) {
	at := now.UTC()
	st.Internal, st.InternalEndedAt = nil, &at
}

// InternalInput is what the administrator confirms.
type InternalInput struct {
	// RunBy is who runs the model; organizations read it.
	RunBy string
	// PassesNothingOn: it runs inside the network and passes nothing on.
	PassesNothingOn bool
	Reason          string
}

// MarkInternal marks the stored provider's address as internal. The caller
// checked the actor's role and a fresh confirmation; expectedVersion is the
// version the address was shown with. Marking again is a new mark: every
// organization chooses again.
func (s *Service) MarkInternal(ctx context.Context, actor *admin.AdminUser, in InternalInput, expectedVersion int, ip, userAgent string) (Settings, error) {
	runBy := strings.TrimSpace(in.RunBy)
	return s.changeMark(ctx, actor, in.Reason, expectedVersion, ip, userAgent, func(st *stored) (consolesetting.Change, error) {
		switch {
		case !st.mayBeInternal():
			return consolesetting.Change{}, ErrNotInternal
		case !in.PassesNothingOn:
			return consolesetting.Change{}, fmt.Errorf("%w: confirm that the model runs inside your network and passes nothing on", ErrInvalid)
		case runBy == "" || utf8.RuneCountInString(runBy) > maxRunBy || strings.ContainsFunc(runBy, unicode.IsControl):
			return consolesetting.Change{}, fmt.Errorf("%w: name who runs the model, in at most %d characters", ErrInvalid, maxRunBy)
		}
		st.Internal = &internalMark{ID: uuid.NewString(), RunBy: runBy, MarkedAt: s.now().UTC(), MarkedBy: actor.ID()}
		return consolesetting.Change{Action: ActionInternalMarked, Title: "Internal AI model (on, " + origin(st.BaseURL) + ")", Method: http.MethodPut,
			Details: map[string]any{detailBaseURL: st.BaseURL, "run_by": runBy}}, nil
	})
}

// UnmarkInternal removes the mark: every organization gets masked data again.
func (s *Service) UnmarkInternal(ctx context.Context, actor *admin.AdminUser, reason string, expectedVersion int, ip, userAgent string) (Settings, error) {
	return s.changeMark(ctx, actor, reason, expectedVersion, ip, userAgent, func(st *stored) (consolesetting.Change, error) {
		if st.Internal == nil {
			return consolesetting.Change{}, nil
		}
		details := map[string]any{detailBaseURL: st.BaseURL, "run_by": st.Internal.RunBy}
		st.endMark(s.now())
		return consolesetting.Change{Action: ActionInternalRemoved, Title: "Internal AI model (off, " + origin(st.BaseURL) + ")", Method: http.MethodDelete, Details: details}, nil
	})
}

func (s *Service) changeMark(ctx context.Context, actor *admin.AdminUser, reason string, expectedVersion int, ip, userAgent string,
	change func(*stored) (consolesetting.Change, error)) (Settings, error) {
	if actor == nil {
		return Settings{}, ErrNoActor
	}
	if s.envLocked {
		return Settings{}, ErrLockedByEnvironment
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return Settings{}, err
	}
	st, _, err := s.store.Fresh(ctx)
	if err != nil {
		return Settings{}, err
	}
	c, err := change(&st)
	if err != nil {
		return Settings{}, err
	}
	if c.Action == "" { // nothing to change
		return s.Get(ctx)
	}
	if _, err := s.store.Put(ctx, st, expectedVersion, actor.ID()); err != nil {
		return Settings{}, err
	}
	c.Key, c.Path, c.Reason, c.Critical, c.Notify = SettingKey, "/api/v1/admin/settings/ai/internal", reason, true, true
	s.recorder.Record(ctx, actor, c, ip, userAgent)
	return s.Get(ctx)
}

// InternalModel is the mark in force, read fresh: none while platform AI is
// off or pinned by the environment. Platform names the model in every case.
func (s *Service) InternalModel(ctx context.Context) (tenant.AIInternalModel, error) {
	if s.envLocked {
		return tenant.AIInternalModel{Platform: tenant.PlatformConnectionName(s.envProvider, "", s.envModel, 0)}, nil
	}
	st, _, err := s.store.Fresh(ctx)
	if err != nil {
		return tenant.AIInternalModel{}, err
	}
	out := tenant.AIInternalModel{EndedAt: st.InternalEndedAt}
	if st.Provider != "" {
		out.Platform = tenant.PlatformConnectionName(st.Provider, st.BaseURL, st.Model, st.Moves)
	}
	if st.Internal != nil && st.Enabled && st.usable() && st.mayBeInternal() {
		out.Mark, out.RunBy = st.Internal.ID, st.Internal.RunBy
	}
	return out, nil
}

// InternalPlatform implements llm.InternalSource.
func (s *Service) InternalPlatform(ctx context.Context, mark string) (llm.Spec, error) {
	if s.envLocked || mark == "" {
		return llm.Spec{}, llm.ErrConnectionChanged
	}
	st, _, err := s.store.Fresh(ctx)
	if err != nil {
		return llm.Spec{}, err
	}
	if st.Internal == nil || st.Internal.ID != mark || !st.Enabled || !st.usable() || !st.mayBeInternal() {
		return llm.Spec{}, llm.ErrConnectionChanged
	}
	return s.open(st)
}

var _ llm.InternalSource = (*Service)(nil)
