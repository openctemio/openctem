package signer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/pkg/jobsign"
)

func signWith(t *testing.T, h http.HandlerFunc) error {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := NewClient("/nonexistent", time.Second)
	c.http, c.baseURL = srv.Client(), srv.URL
	_, err := c.SignJob(context.Background(), jobsign.Statement{Kind: jobsign.Kind})
	return err
}

// Only an answer no statement can cause is the signer being down. The sign
// handler (internal/signer/service.go) answers one statement with 400, 403,
// 413 or 429 and a refusal body; 405 and 415 are answers to a request the
// client never makes; 500 is its own storage or randomness failing.
func TestSignJob_OnlyAnAnswerNoStatementCanCauseIsAnOutage(t *testing.T) {
	refusal := `{"error":"refused","reason":"bad_targets","detail":"x"}`
	cases := []struct {
		name   string
		status int
		body   string
		down   bool
	}{
		{"400 refusal", 400, refusal, false},
		{"403 refusal", 403, refusal, false},
		{"413 refusal", 413, refusal, false},
		{"429 refusal", 429, refusal, false},
		{"400 with a body that is not the signer's", 400, "<html>bad gateway</html>", true},
		{"405", 405, `{"error":"method_not_allowed"}`, true},
		{"415", 415, `{"error":"unsupported_media_type"}`, true},
		{"404", 404, "", true},
		{"500", 500, `{"error":"refused","reason":"internal"}`, true},
		{"503", 503, "", true},
		{"200 without an envelope", 200, `{"nope":1}`, true},
		{"200 not json", 200, `<html>`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := signWith(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			if err == nil {
				t.Fatal("no error")
			}
			if got := errors.Is(err, command.ErrSignerDown); got != tc.down {
				t.Fatalf("signer down = %v, want %v (%v)", got, tc.down, err)
			}
			if refused := errors.Is(err, command.ErrJobRefused); refused == tc.down {
				t.Fatalf("refused = %v, down = %v: one answer is exactly one of them (%v)", refused, tc.down, err)
			}
		})
	}
}

// No answer at all is an outage; a caller that gave up is not.
func TestSignJob_NoAnswerIsAnOutageButAHangUpIsNot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // nothing listens
	c := NewClient("/nonexistent", time.Second)
	c.http, c.baseURL = srv.Client(), srv.URL
	if _, err := c.SignJob(context.Background(), jobsign.Statement{}); !errors.Is(err, command.ErrSignerDown) {
		t.Fatalf("no connection: %v, want an outage", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.SignJob(ctx, jobsign.Statement{}); errors.Is(err, command.ErrSignerDown) {
		t.Fatalf("a caller that gave up: %v, not an outage", err)
	}
}
