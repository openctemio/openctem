package integration

import (
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/scm"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// A proxy's answer says nothing about the token.
func TestClassifyConnFailure_Proxy(t *testing.T) {
	unreachable := &httpsec.ProxyUnreachableError{Err: errors.New("dial tcp: refused")}
	for name, row := range map[string]struct {
		err  error
		want apierror.Code
	}{
		"403":         {&httpsec.ProxyRefusedError{Status: 403}, apierror.CodeIntegrationNetworkRefused},
		"407":         {&httpsec.ProxyRefusedError{Status: 407}, apierror.CodeIntegrationNetworkRefused},
		"429":         {&httpsec.ProxyRefusedError{Status: 429}, apierror.CodeIntegrationNetworkRefused},
		"502":         {&httpsec.ProxyRefusedError{Status: 502}, apierror.CodeIntegrationUnreachable},
		"unreachable": {unreachable, apierror.CodeIntegrationUnreachable},
	} {
		wrapped := &url.Error{Op: "Get", URL: "https://api.github.com/user", Err: row.err}
		for _, err := range []error{
			wrapped,
			errors.Join(scm.ErrAuthFailed, wrapped),
			scm.ErrAuthFailed.Wrap(fmt.Errorf("request: %w", wrapped)),
		} {
			if got := ClassifyConnFailure(err).Code; got != row.want {
				t.Errorf("%s (%v): %s, want %s", name, err, got, row.want)
			}
		}
		// The notification clients report text.
		if got := ClassifySendFailure("send request failed: " + wrapped.Error()).Code; got != row.want {
			t.Errorf("%s as text: %s, want %s", name, got, row.want)
		}
	}
}
