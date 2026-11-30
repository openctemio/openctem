package middleware

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A wrapper installed beneath the global limit (a signed body's digest
// check) keeps the route-level limit authoritative: 12 MiB pass a 16 MiB
// route although the global limit is 10 MiB, and the wrapper sees every byte.
func TestWrapUnreadBody_RouteLimitStillReplacesTheGlobal(t *testing.T) {
	var seen int64
	var read int
	var readErr error
	inner := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		read, readErr = len(b), err
	})
	wrapAndRoute := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WrapUnreadBody(r, func(b io.ReadCloser) io.ReadCloser { return &countingBody{ReadCloser: b, n: &seen} })
		BodyLimit(16<<20)(inner).ServeHTTP(w, r)
	})
	h := BodyLimit(DefaultMaxBodySize)(wrapAndRoute)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/", bytes.NewReader(make([]byte, 12<<20)))
	h.ServeHTTP(httptest.NewRecorder(), req)
	if readErr != nil || read != 12<<20 || seen != 12<<20 {
		t.Fatalf("read %d (wrapper saw %d): %v", read, seen, readErr)
	}

	// Without a route limit the global one still applies.
	h = BodyLimit(DefaultMaxBodySize)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WrapUnreadBody(r, func(b io.ReadCloser) io.ReadCloser { return b })
		inner.ServeHTTP(w, r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/", bytes.NewReader(make([]byte, 12<<20))))
	var tooLarge *http.MaxBytesError
	if !errors.As(readErr, &tooLarge) {
		t.Fatalf("global limit lost: read %d, %v", read, readErr)
	}
}

type countingBody struct {
	io.ReadCloser
	n *int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	*c.n += int64(n)
	return n, err
}
