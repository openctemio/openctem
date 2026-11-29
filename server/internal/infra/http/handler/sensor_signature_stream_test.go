package handler

// A signed sensor request's body is checked against its Content-Digest as
// the route reads it, under the route's own body limit (RFC-052 §4.3): a
// body over the global 10 MiB limit but within the route's is accepted, a
// body that does not match its digest is refused, and a body over the
// route's limit gets 413, not 401.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

// signedChain is the v2 results chain: the global body limit, a signed
// authenticator, then the route's body limit and the verified read.
func signedChain(f *fakeSigned, reached *int, got *[]byte) http.Handler {
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached++
		if b := middleware.V2BodyFromContext(r.Context()); b != nil {
			*got = b.Decoded
		}
		w.WriteHeader(http.StatusNoContent)
	})
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, signed, err := authenticateSigned(r, f, "", time.Now())
			if err != nil {
				protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
				return
			}
			next.ServeHTTP(w, signed)
		})
	}
	limits := protov2.DefaultLimits()
	route := middleware.BodyLimit(limits.MaxContentBytes)(middleware.V2ReadVerified(limits)(final))
	return middleware.BodyLimit(middleware.DefaultMaxBodySize)(auth(route))
}

func signedPut(t *testing.T, s *sensorsig.Signer, body []byte) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/v2/sensor/results/r1", bytes.NewReader(body))
	if err := s.Sign(r, body); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSignedBody_OverTheGlobalLimitWithinTheRoutesIsAccepted(t *testing.T) {
	f, s := newSignedFixture(t)
	var reached int
	var got []byte
	body := bytes.Repeat([]byte("a"), 12<<20)
	rec := httptest.NewRecorder()
	signedChain(f, &reached, &got).ServeHTTP(rec, signedPut(t, s, body))
	if rec.Code != http.StatusNoContent || reached != 1 {
		t.Fatalf("12 MiB signed upload: %d (reached %d): %s", rec.Code, reached, rec.Body.String())
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body not passed on whole: %d bytes", len(got))
	}
}

func TestSignedBody_DigestMismatchIsRefused(t *testing.T) {
	f, s := newSignedFixture(t)
	var reached int
	var got []byte
	body := bytes.Repeat([]byte("a"), 12<<20)
	r := signedPut(t, s, body)
	tampered := bytes.Clone(body)
	tampered[len(tampered)-1] = 'b'
	r.Body = io.NopCloser(bytes.NewReader(tampered))
	rec := httptest.NewRecorder()
	signedChain(f, &reached, &got).ServeHTTP(rec, r)
	if rec.Code < 400 || reached != 0 {
		t.Fatalf("tampered body: %d (reached %d)", rec.Code, reached)
	}
}

func TestSignedBody_OverTheRoutesLimitIs413(t *testing.T) {
	f, s := newSignedFixture(t)
	var reached int
	var got []byte
	body := bytes.Repeat([]byte("a"), int(protov2.DefaultMaxContentBytes)+1)
	rec := httptest.NewRecorder()
	signedChain(f, &reached, &got).ServeHTTP(rec, signedPut(t, s, body))
	if rec.Code != http.StatusRequestEntityTooLarge || reached != 0 {
		t.Fatalf("oversize signed upload: %d (reached %d), want 413", rec.Code, reached)
	}
}

// The authenticator no longer reads the body: a body changed after signing
// passes authentication and fails at its end, and a body the signature
// covers no digest for fails on its first byte.
func TestAuthenticateSigned_BodyCheckedAsRead(t *testing.T) {
	f, s := newSignedFixture(t)
	r := signedRequest(t, s, http.MethodPost, "/api/v2/sensor/heartbeat", `{"a":1}`)
	r.Body = io.NopCloser(strings.NewReader(`{"a":2}`))
	_, r2, err := authenticateSigned(r, f, "", time.Now())
	if err != nil {
		t.Fatalf("headers verify: %v", err)
	}
	if _, err := io.ReadAll(r2.Body); !errors.Is(err, sensorsig.ErrBodyDigest) {
		t.Fatalf("changed body read: %v, want ErrBodyDigest", err)
	}

	r = signedRequest(t, s, http.MethodGet, "/api/v2/sensor/commands", "")
	r.Body = io.NopCloser(strings.NewReader(`smuggled`))
	_, r2, err = authenticateSigned(r, f, "", time.Now())
	if err != nil {
		t.Fatalf("headers verify: %v", err)
	}
	if _, err := io.ReadAll(r2.Body); !errors.Is(err, sensorsig.ErrBodyDigest) {
		t.Fatalf("body without digest read: %v, want ErrBodyDigest", err)
	}

	// A declared body without a covered digest is refused at once.
	r = signedRequest(t, s, http.MethodGet, "/api/v2/sensor/commands", "")
	r.Body = io.NopCloser(strings.NewReader(`smuggled`))
	r.ContentLength = 8
	if _, _, err := authenticateSigned(r, f, "", time.Now()); !errors.Is(err, errSignedRefused) {
		t.Fatalf("declared body without digest: %v", err)
	}
	// A body removed after signing does not match its digest.
	r = signedRequest(t, s, http.MethodPost, "/api/v2/sensor/heartbeat", `{"a":1}`)
	r.Body = http.NoBody
	r.ContentLength = 0
	if _, _, err := authenticateSigned(r, f, "", time.Now()); !errors.Is(err, errSignedRefused) {
		t.Fatalf("removed body: %v", err)
	}
}

// A JSON route that decodes its body must read it to the end first, or a
// valid value followed by tampered bytes would be acted on before the digest
// check. readWholeBody surfaces the mismatch; the routes that decode a
// signed body use it.
func TestReadWholeBody_SurfacesTheDigestCheck(t *testing.T) {
	f, s := newSignedFixture(t)
	r := signedRequest(t, s, http.MethodPost, "/api/v2/sensor/lookups/j/done", `{"ok":true}`)
	r.Body = io.NopCloser(strings.NewReader(`{"ok":true}` + strings.Repeat(" ", 64) + "x"))
	_, r2, err := authenticateSigned(r, f, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readWholeBody(r2, 1<<20); !errors.Is(err, sensorsig.ErrBodyDigest) {
		t.Fatalf("tampered tail: %v, want ErrBodyDigest", err)
	}
	r = signedRequest(t, s, http.MethodPost, "/api/v2/sensor/lookups/j/done", `{"ok":true}`)
	_, r2, _ = authenticateSigned(r, f, "", time.Now())
	if raw, err := readWholeBody(r2, 4); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("over the limit: %q %v", raw, err)
	}
}
