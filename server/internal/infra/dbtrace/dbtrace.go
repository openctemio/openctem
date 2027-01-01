// Package dbtrace measures what the application asks of its database: how many
// statements each request runs, how long it waits for them, and which
// function made a call that was slow. It wraps the database/sql driver and
// never reads or writes a statement's text, its arguments or its rows.
// See docs/development/logging.md, "Slow requests and slow database calls".
package dbtrace

import (
	"context"
	"errors"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/logger"
)

type (
	statsKey struct{}
	jobKey   struct{}
)

// Stats is the database work of one request. It is safe for concurrent use.
type Stats struct {
	requestID string
	calls     atomic.Int64
	nanos     atomic.Int64
}

// Calls is the number of statements run.
func (s *Stats) Calls() int64 { return s.calls.Load() }

// Duration is the time spent on them, added up: statements that run at the
// same time can make it longer than the request.
func (s *Stats) Duration() time.Duration { return time.Duration(s.nanos.Load()) }

// WithStats starts counting the database work done under the returned context.
func WithStats(ctx context.Context, requestID string) (context.Context, *Stats) {
	s := &Stats{requestID: requestID}
	return context.WithValue(ctx, statsKey{}, s), s
}

// WithJob names the background job of the returned context, for the slow call
// line of work that belongs to no request.
func WithJob(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, jobKey{}, name)
}

const (
	// linesPerWindow bounds the slow call lines of one window.
	linesPerWindow = 20
	window         = time.Minute

	// codeQueryCanceled is PostgreSQL's code for a statement it stopped,
	// the statement timeout included.
	codeQueryCanceled = "57014"
)

// Tracer writes the slow call lines. One tracer is shared by every pool of a
// process, so the limit on lines is the process's.
type Tracer struct {
	log       *logger.Logger
	threshold time.Duration
	window    time.Duration

	mu      sync.Mutex
	started time.Time
	lines   int
	leftOut int
}

// NewTracer logs each database call that takes threshold or longer; 0 logs
// none.
func NewTracer(log *logger.Logger, threshold time.Duration) *Tracer {
	return &Tracer{log: log, threshold: threshold, window: window}
}

// finish adds one call's time to its request and logs it when it was slow.
func (t *Tracer) finish(ctx context.Context, start time.Time, err error) {
	d := time.Since(start)
	stats, _ := ctx.Value(statsKey{}).(*Stats)
	if stats != nil {
		stats.nanos.Add(int64(d))
	}
	if t == nil || t.log == nil || t.threshold <= 0 || d < t.threshold || !t.allow() {
		return
	}

	attrs := []any{"caller", caller(), "duration", d}
	if stats != nil {
		attrs = append(attrs, "request_id", stats.requestID)
	} else if job, ok := ctx.Value(jobKey{}).(string); ok {
		attrs = append(attrs, "controller", job)
	}
	if stopped(ctx, err) {
		t.log.Error("database call stopped", append(attrs, "code", codeQueryCanceled)...)
		return
	}
	t.log.Warn("slow database call", attrs...)
}

// stopped reports a statement that ran into a time limit. A caller that went
// away (the context was canceled) is not one.
func stopped(ctx context.Context, err error) bool {
	if errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && string(pqErr.Code) == codeQueryCanceled
}

// allow reports whether one more line may be written in this window.
func (t *Tracer) allow() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if now.Sub(t.started) >= t.window {
		t.reportLeftOut()
		t.started, t.lines = now, 0
	}
	if t.lines < linesPerWindow {
		t.lines++
		return true
	}
	t.leftOut++
	if t.leftOut == 1 {
		// The window may be the last one with a slow call: say how many
		// lines are missing when it ends.
		time.AfterFunc(t.started.Add(t.window).Sub(now), func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.reportLeftOut()
		})
	}
	return false
}

// reportLeftOut writes the number of lines the limit held back. t.mu is held.
func (t *Tracer) reportLeftOut() {
	if t.leftOut > 0 {
		t.log.Warn("slow database calls left out of the log", "count", t.leftOut)
		t.leftOut = 0
	}
}

const (
	modulePath = "github.com/openctemio/openctem/server/"
	ownPackage = modulePath + "internal/infra/dbtrace."
	dbWrapper  = modulePath + "internal/infra/postgres.(*DB)."
)

var closureSuffix = regexp.MustCompile(`(\.(func|gowrap|deferwrap)\d+|\.\d+|-range\d+|\[\.\.\.\])+`)

// caller names the function of this code base that made the call: the nearest
// repository method, otherwise the nearest function.
func caller() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	first := ""
	for {
		f, more := frames.Next()
		if strings.HasPrefix(f.Function, modulePath) &&
			(!strings.HasPrefix(f.Function, ownPackage) || strings.HasSuffix(f.File, "_test.go")) && !strings.HasPrefix(f.Function, dbWrapper) {
			name := shortName(f.Function)
			if recv, _, ok := strings.Cut(name, "."); ok && strings.HasSuffix(recv, "Repository") {
				return name
			}
			if first == "" {
				first = name
			}
		}
		if !more {
			break
		}
	}
	if first == "" {
		return "unknown"
	}
	return first
}

// shortName turns "…/postgres.(*FindingRepository).List.func1" into
// "FindingRepository.List" and "…/scan.Resolve" into "scan.Resolve".
func shortName(function string) string {
	name := closureSuffix.ReplaceAllString(function[strings.LastIndexByte(function, '/')+1:], "")
	pkg, rest, _ := strings.Cut(name, ".")
	if typ, method, ok := strings.Cut(rest, "."); ok {
		return strings.Trim(typ, "(*)") + "." + method
	}
	return pkg + "." + rest
}
