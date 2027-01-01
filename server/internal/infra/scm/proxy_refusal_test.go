package scm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

type answerTransport func(*http.Request) (*http.Response, error)

func (f answerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A connection test reports refused credentials only when the code host said
// so.
func TestConnectionTestNamesWhoRefused(t *testing.T) {
	answers := func(status int) answerTransport {
		return func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Request: r,
				Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}
	}
	proxyRefuses := answerTransport(func(*http.Request) (*http.Response, error) {
		return nil, &httpsec.ProxyRefusedError{Status: http.StatusForbidden}
	})
	clients := map[string]func(answerTransport) Client{
		"github": func(tr answerTransport) Client {
			return &GitHubClient{httpClient: &http.Client{Transport: tr}, baseURL: "https://api.github.com"}
		},
		"gitlab": func(tr answerTransport) Client {
			return &GitLabClient{httpClient: &http.Client{Transport: tr}, baseURL: "https://gitlab.com/api/v4"}
		},
		"azure": func(tr answerTransport) Client {
			return &AzureClient{httpClient: &http.Client{Transport: tr}, baseURL: "https://dev.azure.com",
				config: Config{Organization: "acme"}}
		},
		"bitbucket": func(tr answerTransport) Client {
			return &BitbucketClient{httpClient: &http.Client{Transport: tr}, baseURL: "https://api.bitbucket.org/2.0"}
		},
	}
	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			res, err := client(proxyRefuses).TestConnection(context.Background())
			if err != nil || res.Success {
				t.Fatalf("proxy: %+v %v", res, err)
			}
			var refused *httpsec.ProxyRefusedError
			if !errors.As(res.Cause, &refused) || errors.Is(res.Cause, ErrAuthFailed) {
				t.Errorf("proxy refusal is reported as %v", res.Cause)
			}
			if res.Message == authenticationFailed {
				t.Error("proxy refusal says the authentication failed")
			}
			res, err = client(answers(http.StatusUnauthorized)).TestConnection(context.Background())
			if err != nil || res.Success {
				t.Fatalf("401: %+v %v", res, err)
			}
			if !errors.Is(res.Cause, ErrAuthFailed) || res.Message != authenticationFailed {
				t.Errorf("401 is reported as %q %v", res.Message, res.Cause)
			}
		})
	}
}
