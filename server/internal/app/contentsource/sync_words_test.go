package contentsource

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5/plumbing/transport"

	"github.com/openctemio/openctem/server/internal/infra/fetchers"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// leaks are what a failed test or sync must never return.
var leaks = []string{"198.51.100.23", "dial tcp", "ssrf", "blocked", "postgres", "<html>", "secret-body", "connection refused"}

func testWith(t *testing.T, fetchErr, privateErr error) error {
	t.Helper()
	s := NewService(nil, nil, nil, nil, nil, logger.NewNop())
	s.SetFetcher(func(context.Context, fetchers.GitRequest) (*fetchers.GitSnapshot, error) {
		return nil, fetchErr
	}, func(context.Context, string) (bool, error) { return false, privateErr })
	_, err := s.Test(context.Background(), Actor{TenantID: shared.NewID()}, TestInput{
		Kind: "nuclei-templates", URL: "https://git.example.com/rules.git", Ref: "main",
	})
	if err == nil {
		t.Fatal("test succeeded")
	}
	return err
}

func assertNoLeak(t *testing.T, name, text string) {
	t.Helper()
	for _, l := range leaks {
		if strings.Contains(text, l) {
			t.Errorf("%s: %q carries %q", name, text, l)
		}
	}
}

// A failed fetch is reported in fixed words: never the address dialed, the
// guard's refusal or the Git server's response body.
func TestSourceTest_FetchFailureFixedWords(t *testing.T) {
	dial := &url.Error{Op: "Get", URL: "https://git.example.com/rules.git/info/refs", Err: &net.OpError{
		Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.23"), Port: 443},
		Err: errors.New("connect: connection refused"),
	}}
	cases := map[string]struct {
		err  error
		want string
	}{
		"dial":      {dial, "could not connect"},
		"blocked":   {fmt.Errorf("ssrf guard: %w", httpsec.ErrBlockedDestination), "could not connect"},
		"missing":   {fmt.Errorf("ssrf guard: %w", httpsec.ErrUnresolvable), "could not connect"},
		"auth body": {fmt.Errorf("%w: <html>secret-body</html>", transport.ErrAuthenticationRequired), "refused the credentials"},
		"404 body":  {fmt.Errorf("%w: <html>secret-body</html>", transport.ErrRepositoryNotFound), "repository was not found"},
		"known":     {fetchers.ErrRefNotFound, fetchers.ErrRefNotFound.Error()},
		"too large": {fmt.Errorf("%w: rules/big.yaml is larger than 10 bytes", fetchers.ErrFileTooLarge), fetchers.ErrFileTooLarge.Error()},
	}
	answers := map[string]string{}
	for name, c := range cases {
		err := testWith(t, c.err, nil)
		var se *SyncError
		if !errors.As(err, &se) || se.Code != "FETCH_FAILED" {
			t.Fatalf("%s: err = %v, want a FETCH_FAILED sync error", name, err)
		}
		assertNoLeak(t, name, se.Message)
		if !strings.Contains(se.Message, c.want) {
			t.Errorf("%s: %q, want it to say %q", name, se.Message, c.want)
		}
		answers[name] = se.Message
	}
	if answers["blocked"] != answers["missing"] || answers["blocked"] != answers["dial"] {
		t.Errorf("refused, unresolvable and unreachable answer apart: %v", answers)
	}
}

// A refused host (checked before any fetch) gets one answer whether the name
// does not resolve or resolves to a blocked address.
func TestSourceTest_HostRefusalOneAnswer(t *testing.T) {
	blocked := testWith(t, nil, fmt.Errorf("the repository host is not allowed: %w", httpsec.ErrBlockedDestination))
	missing := testWith(t, nil, fmt.Errorf("the repository host is not allowed: %w", httpsec.ErrUnresolvable))
	if blocked.Error() != missing.Error() {
		t.Fatalf("answers differ: %q vs %q", blocked, missing)
	}
	assertNoLeak(t, "host", blocked.Error())
	if !errors.Is(blocked, shared.ErrValidation) {
		t.Errorf("err = %v, want a validation error", blocked)
	}
}

// The sync path (fetchAndBuild, shared by Test and the scheduled sync) words
// the host refusal the same way.
func TestHostRefusalWords(t *testing.T) {
	a := hostRefusal(httpsec.ErrBlockedDestination, "https://postgres.example.com/x.git")
	b := hostRefusal(httpsec.ErrUnresolvable, "https://postgres.example.com/x.git")
	if a != b {
		t.Fatalf("%q != %q", a, b)
	}
	assertNoLeak(t, "refusal", a)
	if got := hostRefusal(httpsec.ErrBlockedDestination, "https://10.0.0.5/x.git"); !strings.Contains(got, httpsec.RefusedAddressMessage) {
		t.Errorf("typed address: %q", got)
	}
}
