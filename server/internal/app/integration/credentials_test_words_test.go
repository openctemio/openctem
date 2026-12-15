package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A failed credentials test answers in fixed words: never the address the
// platform dialed, the guard's refusal or the remote server's text. A name
// that resolves to a blocked address and a name that does not resolve get
// the same answer.
func TestCredentialsTestFailure_FixedWords(t *testing.T) {
	svc := NewIntegrationService(nil, nil, nil, logger.NewNop())
	dial := &url.Error{Op: "Get", URL: "https://git.example.com/api/v4/user", Err: &net.OpError{
		Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.23"), Port: 443},
		Err: errors.New("connect: connection refused"),
	}}
	cases := map[string]error{
		"dial":         dial,
		"blocked":      fmt.Errorf("Get \"https://postgres.example.com\": ssrf guard: %w", httpsec.ErrBlockedDestination),
		"unresolvable": fmt.Errorf("Get \"https://nope.example.com\": ssrf guard: %w", httpsec.ErrUnresolvable),
		"upstream":     errors.New("gitlab: 500 internal-db-host-7 stack trace"),
	}
	answers := map[string]string{}
	for name, err := range cases {
		res := svc.credentialsTestFailure("gitlab", err)
		if res.Success {
			t.Fatalf("%s: success", name)
		}
		for _, leak := range []string{"198.51.100.23", "postgres", "nope.example.com", "ssrf", "blocked", "internal-db-host-7", "connection refused"} {
			if strings.Contains(res.Message, leak) || strings.Contains(res.Code, leak) {
				t.Errorf("%s: answer %q / %q carries %q", name, res.Code, res.Message, leak)
			}
		}
		answers[name] = res.Code + "|" + res.Message
	}
	if answers["blocked"] != answers["unresolvable"] || answers["blocked"] != answers["dial"] {
		t.Errorf("refused, unresolvable and unreachable answer apart: %v", answers)
	}
	if !strings.HasPrefix(answers["dial"], string(apierror.CodeIntegrationUnreachable)+"|") {
		t.Errorf("dial answer = %s", answers["dial"])
	}
}

// End to end through the SCM client: a base URL on a blocked address fails
// the test with the fixed words only.
func TestTestIntegrationCredentials_BlockedBaseURLFixedWords(t *testing.T) {
	svc := NewIntegrationService(nil, nil, nil, logger.NewNop())
	res, err := svc.TestIntegrationCredentials(context.Background(), TestIntegrationCredentialsInput{
		Category: "scm", Provider: "gitlab", BaseURL: "https://192.168.1.124", AuthType: "token", Credentials: "glpat-xxxxxxxxxxxxxxxxxxxx",
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if res.Success {
		t.Fatal("a blocked base URL tested successfully")
	}
	for _, leak := range []string{"192.168", "ssrf", "blocked", "dial"} {
		if strings.Contains(res.Message, leak) {
			t.Errorf("message %q carries %q", res.Message, leak)
		}
	}
	if res.Code != string(apierror.CodeIntegrationUnreachable) {
		t.Errorf("code = %s, want %s", res.Code, apierror.CodeIntegrationUnreachable)
	}
}

// Notification history shows a stored delivery failure in fixed words: never
// the dialed address, the guard's refusal, the request URL or the remote
// server's answer. A plain sentence of the platform's own stays.
func TestPublicDeliveryError(t *testing.T) {
	unreachable := apierror.DefaultMessage(apierror.CodeIntegrationUnreachable, 0)
	cases := map[string]string{
		"send request failed: Post \"https://hooks.example.com/x?token=s3cr3t\": dial tcp 198.51.100.23:443: connect: connection refused": unreachable,
		"send request failed: Post \"https://hooks.example.com\": ssrf guard: host resolves to a blocked address":                         unreachable,
		"send request failed: Post \"https://hooks.example.com\": ssrf guard: host does not resolve":                                      unreachable,
		"webhook returned status 500: <html>internal-db-host-7</html>":                                                                    apierror.DefaultMessage(apierror.CodeIntegrationUpstreamError, 0),
		"Post \"https://hooks.example.com/x?token=s3cr3t\": EOF":                                                                          deliveryFailedMessage,
		"create client: cipher: message authentication failed":                                                                            deliveryFailedMessage,
		"delivery refused": "delivery refused",
		"":                 "",
	}
	for in, want := range cases {
		got := PublicDeliveryError(in)
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		for _, leak := range []string{"198.51.100.23", "s3cr3t", "ssrf", "blocked", "internal-db-host-7", "hooks.example.com"} {
			if strings.Contains(got, leak) {
				t.Errorf("%q: %q carries %q", in, got, leak)
			}
		}
	}
}
