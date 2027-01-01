package auth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func tokenRefusalSaying(description string) http.RoundTripper {
	return roundTripFunc(func(*http.Request) (*http.Response, error) {
		b, _ := json.Marshal(map[string]string{"error": "invalid_client", "error_description": description})
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{},
			Body: io.NopCloser(bytes.NewReader(b))}, nil
	})
}

// A refused client says which of the two was not accepted, by the provider's
// error number only: a secret made a moment ago can be refused for a while.
func TestDraftTest_NewSecretRefused(t *testing.T) {
	for name, c := range map[string]struct{ description, detail string }{
		"secret": {"AADSTS7000215: free text of the provider", "secret"},
		"app":    {"AADSTS700016: free text of the provider", "app"},
		"other":  {"AADSTS90000: free text of the provider", ""},
		"longer": {"AADSTS70001600: free text of the provider", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSSOTestFixture(t, goodEntraToken())
			m, d := f.prepareEntra(t)
			id, state, binding := f.openDraft(t, d)
			f.sent.next = tokenRefusalSaying(c.description)
			got := f.finishDraft(t, id, state, binding)
			if got.Reason != SSOTestReasonClientRefused || got.Detail != c.detail {
				t.Fatalf("result %+v", got)
			}
			if len(m.outcomes) != 1 || !m.outcomes[0].ClearsPass {
				t.Fatalf("outcome %+v", m.outcomes)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if s := string(raw); strings.Contains(s, "free text") || strings.Contains(s, "AADSTS") {
				t.Fatalf("the answer repeats the provider: %s", s)
			}
		})
	}
}
