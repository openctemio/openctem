package ailimit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type trail struct {
	mu     sync.Mutex
	actors []string
	events []auditapp.AuditEvent
}

func (a *trail) LogEvent(ctx context.Context, actx auditapp.AuditContext, e auditapp.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.actors, a.events = append(a.actors, actx.TenantID+"/"+actx.ActorID), append(a.events, e)
	return nil
}

// A hundred refusals in a minute are one entry with the number; another person,
// setting or organization has its own, and so has the next minute.
func TestGuard_OneEntryAMinute(t *testing.T) {
	log := &trail{}
	g := NewGuard(log, logger.NewNop())
	var ends []func()
	g.after = func(d time.Duration, f func()) {
		require.Equal(t, time.Minute, d)
		ends = append(ends, f)
	}
	on, off := ailimit.Queue{Paused: true}, ailimit.Queue{}
	try := func(tenant, person, setting string) {
		err := g.Check(t.Context(), auditapp.AuditContext{TenantID: tenant, ActorID: person}, ailimit.TightenOnly, setting, on, off)
		require.ErrorIs(t, err, ErrLoosening)
		require.ErrorIs(t, err, shared.ErrForbidden)
	}
	for range 100 {
		try("one", "ann", SettingQueue)
	}
	try("one", "ann", SettingAssistant)
	try("one", "bob", SettingQueue)
	try("two", "ann", SettingQueue)
	require.Empty(t, log.events, "written before the minute was over")
	require.Len(t, ends, 4)
	for _, end := range ends {
		end()
	}
	require.Equal(t, []string{"one/ann", "one/ann", "one/bob", "two/ann"}, log.actors)
	require.Equal(t, 100, log.events[0].Metadata["attempts"])
	require.Equal(t, SettingQueue, log.events[0].Metadata["setting"])
	require.Equal(t, audit.ResultDenied, log.events[0].Result)
	require.Equal(t, 1, log.events[1].Metadata["attempts"])

	try("one", "ann", SettingQueue)
	g.Flush(t.Context())
	require.Len(t, log.events, 5, "the server stops: what is open is written")
	ends[4]()
	require.Len(t, log.events, 5, "written twice")
}

// The entry is written after the request that was refused is over.
func TestGuard_WritesAfterTheRequest(t *testing.T) {
	log := &trail{}
	g := NewGuard(log, logger.NewNop())
	var end func()
	g.after = func(_ time.Duration, f func()) { end = f }
	ctx, over := context.WithCancel(t.Context())
	require.Error(t, g.Check(ctx, auditapp.AuditContext{}, ailimit.TightenOnly, SettingQueue, ailimit.Queue{Paused: true}, ailimit.Queue{}))
	over()
	end()
	require.Len(t, log.events, 1)
}

func TestGuard_WhoMayPass(t *testing.T) {
	log := &trail{}
	g := NewGuard(log, logger.NewNop())
	on, off := ailimit.Queue{Paused: true}, ailimit.Queue{}
	require.NoError(t, g.Check(t.Context(), auditapp.AuditContext{}, ailimit.MayLoosen, SettingQueue, on, off))
	require.NoError(t, g.Check(t.Context(), auditapp.AuditContext{}, ailimit.TightenOnly, SettingQueue, off, on))
	g.Flush(t.Context())
	require.Empty(t, log.events)

	var none *Guard
	require.ErrorIs(t, none.Check(t.Context(), auditapp.AuditContext{}, ailimit.TightenOnly, SettingQueue, on, off), ErrLoosening, "not wired")
	none.Flush(t.Context())
}
