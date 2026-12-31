package middleware

import (
	"context"
	"net/http"
	"sync/atomic"
)

// A response that has begun can no longer change its status. Ended normally,
// a stream that broke off looks whole: a browser saves the file and a client
// reads a shorter list. These two let one handler ask for a broken connection
// instead, which every HTTP client reports as an error.

type responseEnd struct{ whenCut, now atomic.Bool }

type responseEndKey struct{}

// WholeOrBroken says that the response of this request is worth nothing when
// it is not whole: if the time limit cuts it after it began, the connection is
// aborted. Every other response keeps its normal end.
func WholeOrBroken(ctx context.Context) {
	if e, ok := ctx.Value(responseEndKey{}).(*responseEnd); ok {
		e.whenCut.Store(true)
	}
}

// AbortResponse aborts the connection once the handler has returned, for a
// response that has begun and cannot be finished. The handler returns
// normally, so what it still records is kept.
func AbortResponse(ctx context.Context) {
	e, ok := ctx.Value(responseEndKey{}).(*responseEnd)
	if !ok {
		panic(http.ErrAbortHandler) // no timeout middleware around the handler
	}
	e.now.Store(true)
}
