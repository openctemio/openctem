package integration

// Why a connection test or a call to a connected service failed, as one of
// the INTEGRATION_* codes of pkg/apierror and a safe sentence. The cause
// itself (an upstream body, a dial error with an internal address, a Go
// error that names the integration by id) is logged, never stored on the
// integration or returned: the status is read back by everyone with
// integrations:read, and the console words it from the code
// (docs/architecture/error-responses.md).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/scm"
	"github.com/openctemio/openctem/server/pkg/apierror"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	emailpkg "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// ConnFailure is a classified connection failure.
type ConnFailure struct {
	Code    apierror.Code
	Message string
}

func connFailure(code apierror.Code) ConnFailure {
	return ConnFailure{Code: code, Message: apierror.DefaultMessage(code, 0)}
}

// blockedRe matches the egress guard's refusals (pkg/httpsec): a host or an
// address the outbound policy does not allow.
var blockedRe = regexp.MustCompile(`(?i)\bblocked (address|hostname)\b|\bis blocked\b|resolves to (a )?blocked`)

// ClassifyConnFailure maps the error of a connection attempt to a code.
// Order matters: a missing or unreadable credential is known before any
// call; a network failure explains an auth-looking wrapper ("authentication
// failed: dial tcp ..."); an upstream HTTP status is more precise than the
// sentinel a client wrapped it in.
func ClassifyConnFailure(err error) ConnFailure {
	switch {
	case err == nil:
		return ConnFailure{}
	}
	// A proxy's answer is not the service's: nothing below may read a status
	// or a credential out of it.
	var refused *httpsec.ProxyRefusedError
	if errors.As(err, &refused) {
		return proxyRefusal(refused.Status)
	}
	var proxyDown *httpsec.ProxyUnreachableError
	if errors.As(err, &proxyDown) {
		return connFailure(apierror.CodeIntegrationUnreachable)
	}
	// On hold: nothing was sent. Some clients report it as text only.
	if errors.Is(err, httpsec.ErrRouteHeld) || strings.Contains(err.Error(), httpsec.ErrRouteHeld.Error()) {
		return connFailure(apierror.CodeIntegrationNetworkRefused)
	}
	switch {
	case errors.Is(err, integrationdom.ErrNoCredentials):
		return connFailure(apierror.CodeIntegrationNoCredentials)
	// The domain sentinel, not the service one: ErrCredentialsUnreadable also
	// wraps scm.ErrAuthFailed, and an SCM error matches any error that wraps
	// its code, so errors.Is(authErr, ErrCredentialsUnreadable) is true.
	case errors.Is(err, integrationdom.ErrCredentialsUnreadable):
		return connFailure(apierror.CodeIntegrationCredentialsUnreadable)
	case errors.Is(err, emailpkg.ErrTenantRelayPolicy):
		return connFailure(apierror.CodeIntegrationEmailRelayPolicy)
	// A refused destination and an unreachable one are one answer: a
	// separate "blocked" would tell a name that resolves inside the
	// platform's network from one that does not resolve (httpsec,
	// OutboundUnreachable).
	case blockedRe.MatchString(err.Error()), errors.Is(err, httpsec.ErrBlockedDestination),
		errors.Is(err, httpsec.ErrUnresolvable), isUnreachable(err):
		return connFailure(apierror.CodeIntegrationUnreachable)
	}
	if code, ok := upstreamStatusCode(err); ok {
		return connFailure(code)
	}
	switch {
	case errors.Is(err, scm.ErrAuthFailed), errors.Is(err, integrationdom.ErrCredentialsInvalid):
		return connFailure(apierror.CodeIntegrationAuthFailed)
	case errors.Is(err, scm.ErrPermissionDenied):
		return connFailure(apierror.CodeIntegrationForbidden)
	case errors.Is(err, scm.ErrNotFound):
		return connFailure(apierror.CodeIntegrationNotFound)
	case errors.Is(err, scm.ErrRateLimited):
		return connFailure(apierror.CodeIntegrationRateLimited)
	}
	return connFailure(apierror.CodeIntegrationTestFailed)
}

// proxyRefusal names a proxy's answer other than 200: a 5xx is a proxy that
// could not connect; anything else is the network not allowing it.
func proxyRefusal(status int) ConnFailure {
	if status >= 500 {
		return connFailure(apierror.CodeIntegrationUnreachable)
	}
	return connFailure(apierror.CodeIntegrationNetworkRefused)
}

// sendProxyRefusalRe finds a proxy's refusal in a notification client's
// failure text (httpsec.ProxyRefusedError).
var sendProxyRefusalRe = regexp.MustCompile(`the proxy refused the connection \(status (\d{3})\)`)

// isUnreachable reports a failure to reach the service at all: DNS, refused
// or reset connections, timeouts, TLS and certificate errors.
func isUnreachable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	var urlErr *url.Error
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	if errors.As(err, &dnsErr) || errors.As(err, &opErr) || errors.As(err, &certErr) ||
		errors.As(err, &unknownAuth) || errors.As(err, &hostErr) {
		return true
	}
	if errors.As(err, &urlErr) && (urlErr.Timeout() || urlErr.Err != nil && isUnreachable(urlErr.Err)) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return false
}

// upstreamStatusCode maps an upstream HTTP status (httpsec's
// UpstreamStatusError, which never holds the body) to a code.
func upstreamStatusCode(err error) (apierror.Code, bool) {
	var us *httpsec.UpstreamStatusError
	if !errors.As(err, &us) {
		return "", false
	}
	return codeForStatus(us.Status)
}

func codeForStatus(status int) (apierror.Code, bool) {
	switch {
	case status == 401:
		return apierror.CodeIntegrationAuthFailed, true
	case status == 403:
		return apierror.CodeIntegrationForbidden, true
	case status == 404:
		return apierror.CodeIntegrationNotFound, true
	case status == 429:
		return apierror.CodeIntegrationRateLimited, true
	case status >= 500:
		return apierror.CodeIntegrationUpstreamError, true
	}
	return "", false
}

// sendStatusRe finds the upstream status in a notification client's failure
// text ("slack returned status 404: ...").
var sendStatusRe = regexp.MustCompile(`returned status (\d{3})`)

// classifyMailSignIn names a sign-in to a mail server that was not tried:
// the server offers no method this platform uses, or the connection is not
// encrypted. The message lists what the server offers, from a fixed list of
// names, and the console reads it from there.
func classifyMailSignIn(cause error) (ConnFailure, bool) {
	if errors.Is(cause, emailpkg.ErrSignInNeedsTLS) {
		return connFailure(apierror.CodeIntegrationEmailSignInNoTLS), true
	}
	var sm *emailpkg.SignInMethodError
	if !errors.As(cause, &sm) {
		return ConnFailure{}, false
	}
	f := connFailure(apierror.CodeIntegrationEmailSignInMethod)
	if len(sm.Offered) > 0 {
		f.Message += " Offered: " + sm.Methods() + "."
	}
	return f, true
}

// ClassifySendFailure maps the failure text of a notification test (the
// notifier clients report text, not errors) to a code. The text itself is
// never stored.
func ClassifySendFailure(text string) ConnFailure {
	if m := sendProxyRefusalRe.FindStringSubmatch(text); m != nil {
		status, _ := strconv.Atoi(m[1])
		return proxyRefusal(status)
	}
	if strings.Contains(text, "the proxy cannot be reached") {
		return connFailure(apierror.CodeIntegrationUnreachable)
	}
	if m := sendStatusRe.FindStringSubmatch(text); m != nil {
		status, _ := strconv.Atoi(m[1])
		if code, ok := codeForStatus(status); ok {
			return connFailure(code)
		}
	}
	lower := strings.ToLower(text)
	switch {
	case blockedRe.MatchString(text), strings.Contains(lower, "does not resolve"),
		strings.Contains(lower, "send request failed"), strings.Contains(lower, "timeout"),
		strings.Contains(lower, "no such host"), strings.Contains(lower, "connection refused"):
		// One answer for a refused and an unreachable destination (see
		// ClassifyConnFailure).
		return connFailure(apierror.CodeIntegrationUnreachable)
	}
	return connFailure(apierror.CodeIntegrationTestFailed)
}

// deliveryFailedMessage words a delivery failure that is neither an upstream
// status nor a failure to reach the service.
const deliveryFailedMessage = "The delivery failed. Test the connection to see why."

// addressLikeRe finds an IPv4 address or an IPv6 address with "::".
var addressLikeRe = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b|[0-9a-fA-F]*::[0-9a-fA-F]+`)

// PublicDeliveryError is the text of a stored delivery failure as the
// organization reads it (notification history). The stored text is the
// notifier's own: it can name the address the platform dialed, the
// outbound guard's refusal or quote the remote server's answer. An upstream
// status and a failure to reach the service are told in their fixed words;
// any other text that looks technical gets one fixed sentence. Applied on
// read, so rows stored before are covered too.
func PublicDeliveryError(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	f := ClassifySendFailure(text)
	switch f.Code {
	case apierror.CodeIntegrationTestFailed:
		lower := strings.ToLower(text)
		if apierror.IsTechnical(text) || strings.Contains(lower, "ssrf guard") || strings.Contains(lower, "returned status") ||
			strings.Contains(lower, "send request") || strings.Contains(lower, "client:") || strings.Contains(lower, "://") ||
			strings.Contains(lower, "eof") || addressLikeRe.MatchString(text) {
			return deliveryFailedMessage
		}
		return text
	default:
		return f.Message
	}
}
