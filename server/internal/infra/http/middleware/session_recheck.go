package middleware

import (
	"context"
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// ErrSessionRecheck is a session that no longer passes its own route's
// checks.
var ErrSessionRecheck = errors.New("the session no longer passes its checks")

// ErrSessionRecheckUnavailable is a check that could not be made now (a
// dependency is down, or a rate limit).
var ErrSessionRecheckUnavailable = errors.New("the session could not be checked")

const sessionRecheckKey logger.ContextKey = "session_recheck"

type recheckSlotKey struct{}

// WithSessionRecheck mounts chain and lets the handler run it again while it
// works (RecheckSession). It is for a request that outlives an ordinary one,
// such as a streamed answer: the person's rights are read when the request
// starts, and a role removed or a session signed out a minute later must
// count from then on.
//
// Checking again means running the very same middlewares, as a GET with the
// request's own credentials and on the context the request had before the
// chain first ran. Nothing an earlier pass put in the context is reused, so
// the result is what a new request of the same person would get.
func WithSessionRecheck(chain ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	build := func(h http.Handler) http.Handler {
		for i := len(chain) - 1; i >= 0; i-- {
			h = chain[i](h)
		}
		return h
	}
	again := build(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if slot, ok := r.Context().Value(recheckSlotKey{}).(*context.Context); ok {
			*slot = r.Context()
		}
	}))
	return func(next http.Handler) http.Handler {
		first := build(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := r.Context()
			recheck := func() (context.Context, error) {
				var fresh context.Context
				req := r.Clone(context.WithValue(base, recheckSlotKey{}, &fresh))
				req.Method, req.Body, req.ContentLength = http.MethodGet, http.NoBody, 0
				rec := &statusOnlyWriter{header: http.Header{}}
				again.ServeHTTP(rec, req)
				switch {
				case fresh != nil:
					return fresh, nil
				case rec.status == http.StatusTooManyRequests || rec.status >= http.StatusInternalServerError || base.Err() != nil:
					return nil, ErrSessionRecheckUnavailable
				default:
					return nil, ErrSessionRecheck
				}
			}
			first.ServeHTTP(w, r.WithContext(context.WithValue(base, sessionRecheckKey, recheck)))
		})
	}
}

// RecheckSession runs the request's session checks again and returns a
// context with the person's current identity and rights. It keeps parent's
// deadline and cancellation; call cancel when done with it. A route mounted
// without WithSessionRecheck gets an error, never the old context.
func RecheckSession(parent context.Context) (ctx context.Context, cancel context.CancelFunc, err error) {
	recheck, ok := parent.Value(sessionRecheckKey).(func() (context.Context, error))
	if !ok {
		return nil, nil, ErrSessionRecheckUnavailable
	}
	fresh, err := recheck()
	if err != nil {
		return nil, nil, err
	}
	ctx, stop := context.WithCancelCause(fresh)
	detach := context.AfterFunc(parent, func() { stop(context.Cause(parent)) })
	return ctx, func() { detach(); stop(context.Canceled) }, nil
}

// statusOnlyWriter keeps the status of a refusal and drops its body.
type statusOnlyWriter struct {
	header http.Header
	status int
}

func (w *statusOnlyWriter) Header() http.Header { return w.header }

func (w *statusOnlyWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *statusOnlyWriter) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return len(b), nil
}
