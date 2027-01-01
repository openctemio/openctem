package middleware

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Timeout adds a timeout to each request context.
// If the handler takes longer than the timeout, the request is canceled.
//
// Prefer TimeoutWithLogger — this variant cannot log a recovered panic.
func Timeout(timeout time.Duration) func(http.Handler) http.Handler {
	return TimeoutWithLogger(timeout, nil)
}

// TimeoutWithLogger is Timeout plus a logger for panics recovered inside the
// handler goroutine.
//
// This middleware runs the handler on its OWN goroutine, so the Recovery
// middleware — which sits further out, i.e. on the parent goroutine — cannot see
// a panic raised here. Go terminates the whole program on an unrecovered panic in
// ANY goroutine, and net/http's per-connection recover does not apply to a
// goroutine we started ourselves. Without the recover below, a single panic on
// any route killed the process and dropped every in-flight request. The recover
// must therefore live INSIDE the goroutine; it mirrors RecoveryWithConfig's
// behavior (log + 500) rather than re-panicking onto the parent.
func TimeoutWithLogger(timeout time.Duration, log *logger.Logger) func(http.Handler) http.Handler {
	return timeoutHandler(func(*http.Request) time.Duration { return timeout }, log)
}

// TimeoutWithStreams is TimeoutWithLogger with a longer limit for the
// streamed answers streams names (it returns 0 for every other request).
func TimeoutWithStreams(timeout time.Duration, streams func(*http.Request) time.Duration, log *logger.Logger) func(http.Handler) http.Handler {
	return timeoutHandler(func(r *http.Request) time.Duration { return max(timeout, streams(r)) }, log)
}

func timeoutHandler(limit func(*http.Request) time.Duration, log *logger.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), limit(r))
			defer cancel()
			end := &responseEnd{}
			ctx = context.WithValue(ctx, responseEndKey{}, end)

			// Create a channel to signal completion
			done := make(chan struct{})

			// Use a custom response writer to prevent writing after timeout
			tw := &timeoutWriter{
				ResponseWriter: w,
				done:           done,
				ctx:            ctx,
				h:              w.Header().Clone(),
			}

			go func() {
				// close(done) is its own defer so the recover below can `return`
				// after writing the 500 without skipping it (defers run LIFO).
				defer close(done)
				defer func() {
					if rec := recover(); rec != nil {
						metrics.RecordPanic("http")
						if log != nil {
							log.Error("panic recovered in request handler",
								"error", rec,
								"stack", string(debug.Stack()),
								"request_id", GetRequestID(r.Context()),
								// Sanitized: the path is attacker-controlled and the text
								// handler emits plain lines, so a raw CR/LF here would let a
								// caller forge log entries (CodeQL go/log-injection).
								"path", logger.SanitizeValue(RedactPath(r.URL.Path)),
							)
						}
						// Report a 500 unless something was already written, or
						// the timeout path has taken ownership of the response.
						tw.mu.Lock()
						handled := tw.written || tw.timedOut
						tw.written = true
						tw.mu.Unlock()
						if !handled {
							apierror.InternalServerError("").WriteJSON(tw.ResponseWriter)
							return
						}
					}
				}()
				next.ServeHTTP(tw, r.WithContext(ctx))
			}()

			select {
			case <-done:
				if end.now.Load() {
					panic(http.ErrAbortHandler)
				}
				tw.commitTrailers()
				return
			case <-ctx.Done():
				// Timeout occurred
				// A read deadline that expires cancels the request's context
				// too. That is not the request timing out: the handler, which
				// is no longer reading, still answers.
				if errors.Is(ctx.Err(), context.Canceled) && tw.readBounded() {
					<-done
					tw.commitTrailers()
					return
				}

				tw.mu.Lock()
				defer tw.mu.Unlock()

				// The response ends here. The handler may still be running: every
				// later write of it is refused, also after a first one.
				tw.timedOut = true
				if !tw.written {
					apierror.New(http.StatusGatewayTimeout, "TIMEOUT", "Request timeout").WriteJSON(w)
				} else if end.now.Load() || end.whenCut.Load() {
					panic(http.ErrAbortHandler)
				}
			}
		})
	}
}

// timeoutWriter wraps http.ResponseWriter to handle timeout scenarios.
//
// The handler gets its OWN header map (h). It runs on another goroutine than
// the timeout path, which writes the 504 into the real header map; sharing
// that map made a handler that set a header after the timeout fire a
// concurrent map write, a fatal error that kills the process. h is copied to
// the real header under mu when the handler first writes, and never after a
// timeout.
type timeoutWriter struct {
	http.ResponseWriter
	done     chan struct{}
	ctx      context.Context
	mu       sync.Mutex
	h        http.Header
	written  bool
	timedOut bool
	// readDeadline is set while the handler bounds the reading of the body.
	readDeadline bool
}

func (tw *timeoutWriter) readBounded() bool {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	return tw.readDeadline && !tw.timedOut
}

// expiredLocked reports whether the deadline has passed before the handler
// wrote anything, and then takes the response away from the handler. The
// handler and the timeout path both see ctx.Done at the deadline; without
// this check the handler could write its own status before the timeout path
// took the lock, and the 504 was lost. Callers hold tw.mu.
func (tw *timeoutWriter) expiredLocked() bool {
	if tw.timedOut {
		return true
	}
	if !tw.written && tw.ctx != nil && tw.ctx.Err() == context.DeadlineExceeded {
		tw.timedOut = true
		return true
	}
	return false
}

// Header returns the handler's own header map (see timeoutWriter).
func (tw *timeoutWriter) Header() http.Header { return tw.h }

// commitHeaderLocked copies the handler's headers to the real response once,
// before its first write. Callers hold tw.mu.
func (tw *timeoutWriter) commitHeaderLocked() {
	if tw.written {
		return
	}
	dst := tw.ResponseWriter.Header()
	for k := range dst {
		if _, ok := tw.h[k]; !ok {
			delete(dst, k)
		}
	}
	for k, v := range tw.h {
		dst[k] = v
	}
}

// commitTrailers copies the trailers the handler declared to the real response.
// They get their values after the first write, when commitHeaderLocked has
// already run. Called once the handler has ended.
func (tw *timeoutWriter) commitTrailers() {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if tw.timedOut || !tw.written {
		return
	}
	dst := tw.ResponseWriter.Header()
	for _, names := range tw.h.Values("Trailer") {
		for name := range strings.SplitSeq(names, ",") {
			key := http.CanonicalHeaderKey(strings.TrimSpace(name))
			if v, ok := tw.h[key]; ok {
				dst[key] = v
			}
		}
	}
}

// Write implements http.ResponseWriter. Same CodeQL
// go/reflected-xss false-positive note as the other middleware
// wrappers: transparent passthrough that only gates writes on the
// timeout state. Output escaping remains the handler's
// responsibility. Dismiss as wrapper-level false-positive.
func (tw *timeoutWriter) Write(b []byte) (int, error) {
	tw.mu.Lock()
	defer tw.mu.Unlock()

	if tw.expiredLocked() {
		return 0, context.DeadlineExceeded
	}

	tw.commitHeaderLocked()
	tw.written = true
	return tw.ResponseWriter.Write(b)
}

func (tw *timeoutWriter) WriteHeader(code int) {
	tw.mu.Lock()
	defer tw.mu.Unlock()

	if tw.expiredLocked() {
		return
	}

	tw.commitHeaderLocked()
	tw.written = true
	tw.ResponseWriter.WriteHeader(code)
}

// FlushError sends what was written so far (http.ResponseController). It holds
// the same lock as Write, so a flush never reaches a response the timeout path
// took over.
func (tw *timeoutWriter) FlushError() error {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if tw.expiredLocked() {
		return context.DeadlineExceeded
	}
	tw.commitHeaderLocked()
	tw.written = true
	return http.NewResponseController(tw.ResponseWriter).Flush()
}

// SetWriteDeadline moves the connection's write deadline
// (http.ResponseController), for a stream longer than the server's limit.
func (tw *timeoutWriter) SetWriteDeadline(t time.Time) error {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if tw.expiredLocked() {
		return context.DeadlineExceeded
	}
	return http.NewResponseController(tw.ResponseWriter).SetWriteDeadline(t)
}

// SetReadDeadline bounds the reading of the request body
// (http.ResponseController).
func (tw *timeoutWriter) SetReadDeadline(t time.Time) error {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if tw.expiredLocked() {
		return context.DeadlineExceeded
	}
	err := http.NewResponseController(tw.ResponseWriter).SetReadDeadline(t)
	if err == nil {
		tw.readDeadline = !t.IsZero()
	}
	return err
}

// Hijack implements http.Hijacker interface to support WebSocket connections.
func (tw *timeoutWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := tw.ResponseWriter.(http.Hijacker); ok {
		return hijacker.Hijack()
	}
	return nil, nil, fmt.Errorf("timeoutWriter: underlying ResponseWriter does not implement http.Hijacker")
}
