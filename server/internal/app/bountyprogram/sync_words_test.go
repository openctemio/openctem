package bountyprogram

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	bp "github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// A failed source read is stored and returned in fixed words: never the
// address the platform dialed, the outbound guard's refusal or the source's
// answer. A refused name and a missing name read alike.
func TestSync_FailureFixedWords(t *testing.T) {
	ctx := context.Background()
	dial := &url.Error{Op: "Get", URL: "https://scope.acme.example/scope.txt", Err: &net.OpError{
		Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.23"), Port: 443},
		Err: errors.New("connect: connection refused"),
	}}
	cases := map[string]struct {
		err  error
		want string
	}{
		"dial":     {fmt.Errorf("fetch: %w", dial), httpsec.OutboundMessage(httpsec.OutboundUnreachable)},
		"blocked":  {fmt.Errorf("fetch: Get \"https://postgres.acme.example\": ssrf guard: %w", httpsec.ErrBlockedDestination), httpsec.OutboundMessage(httpsec.OutboundUnreachable)},
		"missing":  {fmt.Errorf("fetch: Get \"https://nope.acme.example\": ssrf guard: %w", httpsec.ErrUnresolvable), httpsec.OutboundMessage(httpsec.OutboundUnreachable)},
		"401":      {&httpsec.UpstreamStatusError{Provider: "scope source", Status: 401}, httpsec.OutboundMessage(httpsec.OutboundAuth)},
		"decode":   {fmt.Errorf("%w: decode program: invalid character '<' secret-body", bp.ErrSourceUnreadable), bp.ErrSourceUnreadable.Error()},
		"too big":  {bp.ErrScopeTooLarge, bp.ErrScopeTooLarge.Error()},
		"raw text": {errors.New("internal-db-host-7 said no"), httpsec.OutboundMessage(httpsec.OutboundFailed)},
	}
	stored := map[string]string{}
	for name, c := range cases {
		svc, repo, fetch, p, user := syncService(t)
		if _, err := svc.ConfigureSource(ctx, p.TenantID, user, p.ID, bp.SyncSourceInput{Source: bp.ScopeSourceAPI,
			Handle: "acme", Username: "jdoe", Token: "secret"}); err != nil {
			t.Fatal(err)
		}
		fetch.err = c.err
		_, err := svc.Sync(ctx, p.TenantID, user, p.ID)
		if !errors.Is(err, bp.ErrSyncFailed) {
			t.Fatalf("%s: err = %v", name, err)
		}
		last := repo.programs[p.ID].Sync.LastError
		if last != c.want {
			t.Errorf("%s: last error %q, want %q", name, last, c.want)
		}
		for _, text := range []string{last, err.Error()} {
			for _, leak := range []string{"198.51.100.23", "dial tcp", "ssrf", "blocked", "postgres", "nope.acme", "secret-body", "internal-db-host-7", "connection refused"} {
				if strings.Contains(text, leak) {
					t.Errorf("%s: %q carries %q", name, text, leak)
				}
			}
		}
		stored[name] = last
	}
	if stored["blocked"] != stored["missing"] || stored["blocked"] != stored["dial"] {
		t.Errorf("refused, unresolvable and unreachable read apart: %v", stored)
	}
}
