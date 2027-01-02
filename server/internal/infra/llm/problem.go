package llm

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"syscall"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// What can be wrong with a connection, for the person who tests it. Both settings
// pages have one sentence for each, with what to do.
const (
	ProblemNameNotFound      = "name_not_found"
	ProblemBlockedAddress    = "blocked_address"
	ProblemProxy             = "proxy"
	ProblemCertificate       = "certificate"
	ProblemConnectionRefused = "connection_refused"
	ProblemUnreachable       = "unreachable"
	ProblemNoConnection      = "no_connection_in_time"
	ProblemTimeout           = "timeout"
	ProblemAuthFailed        = "auth_failed"
	ProblemAccessDenied      = "access_denied"
	ProblemQuota             = "quota_exceeded"
	ProblemRateLimited       = "rate_limited"
	ProblemModelNotAvailable = "model_not_available"
	ProblemWrongAddress      = "wrong_address"
	ProblemMissingV1         = "missing_v1"
	ProblemNotAnAIAnswer     = "not_an_ai_answer"
	ProblemInvalidAnswer     = "invalid_answer"
	ProblemNotSupported      = "request_not_supported"
	ProblemNotWorking        = "not_working"
	ProblemModelLoading      = "model_loading"
	ProblemOther             = "provider_error"
)

// Problems are all of them.
var Problems = []string{ProblemNameNotFound, ProblemBlockedAddress, ProblemProxy, ProblemCertificate, ProblemConnectionRefused,
	ProblemUnreachable, ProblemNoConnection, ProblemTimeout, ProblemAuthFailed, ProblemAccessDenied, ProblemQuota, ProblemRateLimited,
	ProblemModelNotAvailable, ProblemWrongAddress, ProblemMissingV1, ProblemNotAnAIAnswer, ProblemInvalidAnswer,
	ProblemNotSupported, ProblemNotWorking, ProblemModelLoading, ProblemOther}

// errNoConnection: the provider was not reached at all. For a run it is a provider
// that is away.
var errNoConnection = fmt.Errorf("%w: no connection", ErrUnavailable)

// errModelLoading: the server is there and gets its model ready. A run waits for it.
var errModelLoading = fmt.Errorf("%w: the model is loading", ErrUnavailable)

// Problem names what err says about the connection ("" for no error). SECURITY: what
// it says about an address before anything answered is for platform administrators.
func Problem(err error, provider, baseURL string) string {
	if err == nil {
		return ""
	}
	var (
		refused *httpsec.ProxyRefusedError
		away    *httpsec.ProxyUnreachableError
		dns     *net.DNSError
		call    *refusedCall
	)
	switch {
	// First: a proxy that is not there also refuses a connection or has no name.
	case errors.As(err, &refused), errors.As(err, &away), errors.Is(err, httpsec.ErrRouteHeld):
		return ProblemProxy
	case errors.Is(err, httpsec.ErrUnresolvable), errors.As(err, &dns):
		return ProblemNameNotFound
	case errors.Is(err, httpsec.ErrBlockedDestination):
		return ProblemBlockedAddress
	case errors.Is(err, syscall.ECONNREFUSED):
		return ProblemConnectionRefused
	case errors.Is(err, errNoConnection):
		return ProblemUnreachable
	case errors.Is(err, ErrTimeout) && errors.As(err, &call) && !call.sent:
		return ProblemNoConnection
	case (errors.Is(err, ErrWrongAddress) || errors.Is(err, ErrNotAnAIAnswer)) && missingV1(provider, baseURL):
		return ProblemMissingV1
	}
	for _, p := range []struct {
		is   error
		name string
	}{
		{ErrModelNotAvailable, ProblemModelNotAvailable},
		{ErrQuota, ProblemQuota},
		{ErrAuthFailed, ProblemAuthFailed},
		{ErrAccessDenied, ProblemAccessDenied},
		{ErrWrongAddress, ProblemWrongAddress},
		{ErrNotAnAIAnswer, ProblemNotAnAIAnswer},
		{ErrCertificate, ProblemCertificate},
		{ErrNotSupported, ProblemNotSupported},
		{ErrTimeout, ProblemTimeout},
		{ErrRateLimited, ProblemRateLimited},
		{ErrInvalidResponse, ProblemInvalidAnswer},
		{errModelLoading, ProblemModelLoading},
		{ErrUnavailable, ProblemNotWorking},
	} {
		if errors.Is(err, p.is) {
			return p.name
		}
	}
	return ProblemOther
}

// noVersionHost is DeepSeek, whose address has no version.
const noVersionHost = "api.deepseek.com"

var versionInPath = regexp.MustCompile(`/v\d+[a-z0-9]*(/|$)`)

// missingV1 reports an address without a version in a format that needs one there;
// the other formats add it themselves.
func missingV1(provider, baseURL string) bool {
	if provider != ProviderOpenAICompatible && provider != ProviderOpenAIResponses {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(baseURL))
	return err == nil && u.Host != "" && !strings.EqualFold(u.Hostname(), noVersionHost) && !versionInPath.MatchString(u.Path)
}

// TestRequest is the question of a connection test: no finding data.
func TestRequest() CompletionRequest {
	return CompletionRequest{UserPrompt: `Reply with this JSON and nothing else: {"ok":true}`, MaxTokens: 20, JSONMode: true, Once: true}
}

// ShownAddress is a typed base URL for an audit row: "" when a part of it could be a
// secret (a user, a query) or it is no URL.
func ShownAddress(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > 500 {
		return ""
	}
	return u.String()
}
