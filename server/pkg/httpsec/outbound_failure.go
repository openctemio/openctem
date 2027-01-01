package httpsec

// Why an outbound call to a URL an organization chose failed, in fixed
// words. The cause of such a failure is never shown to the organization: a
// dial error names the address the platform connected to, a resolver error
// names the platform's resolver, a refusal tells "this name exists inside
// the platform's network" apart from "this name does not exist", and an
// upstream body can quote anything the remote server holds. Callers return
// OutboundFailure.Message (or their own code for Kind) and log the cause
// server-side only, sanitized (logger.SanitizeError).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
)

// OutboundKind is the class of an outbound failure.
type OutboundKind string

// Outbound failure classes.
const (
	// OutboundUnreachable: no connection was made. The host name does not
	// resolve, resolves to an address the outbound policy does not allow, or
	// the connection was refused, reset or had no route. These are one class
	// on purpose: telling them apart would tell which names exist inside the
	// platform's network.
	OutboundUnreachable OutboundKind = "unreachable"
	// OutboundTimeout: a connection to an allowed address did not answer in
	// time.
	OutboundTimeout OutboundKind = "timeout"
	// OutboundCertificate: the server's TLS certificate is not trusted.
	OutboundCertificate OutboundKind = "certificate"
	// OutboundAuth: the server refused the credentials (HTTP 401 or 403).
	OutboundAuth OutboundKind = "auth"
	// OutboundNotFound: the server answered that the address does not exist
	// (HTTP 404 or 410).
	OutboundNotFound OutboundKind = "not_found"
	// OutboundRateLimited: the server is limiting requests (HTTP 429).
	OutboundRateLimited OutboundKind = "rate_limited"
	// OutboundServerError: the server answered with an error (HTTP 5xx).
	OutboundServerError OutboundKind = "server_error"
	// OutboundBadAnswer: the server answered, but not with what was expected
	// (another HTTP status, a body that does not decode).
	OutboundBadAnswer OutboundKind = "bad_answer"
	// OutboundFailed: any other failure.
	OutboundFailed OutboundKind = "failed"
)

// The fixed words of each class.
var outboundMessages = map[OutboundKind]string{
	OutboundUnreachable: "Could not connect to the server. Check the address and that the server is online and reachable from the platform.",
	OutboundTimeout:     "The server did not answer in time. Try again later.",
	OutboundCertificate: "The server's certificate is not trusted.",
	OutboundAuth:        "The server refused the credentials.",
	OutboundNotFound:    "The server answered that the address was not found.",
	OutboundRateLimited: "The server is limiting requests. Try again later.",
	OutboundServerError: "The server answered with an error. Try again later.",
	OutboundBadAnswer:   "The server's answer could not be used.",
	OutboundFailed:      "The request to the server failed.",
}

// OutboundMessage is the fixed sentence of a class.
func OutboundMessage(k OutboundKind) string {
	if m, ok := outboundMessages[k]; ok {
		return m
	}
	return outboundMessages[OutboundFailed]
}

// OutboundFailure is a classified outbound failure: its class and the fixed
// sentence for it. It never holds any part of the cause.
type OutboundFailure struct {
	Kind    OutboundKind
	Message string
}

// StatusCoder is an error that carries an HTTP status (go-git's transport
// error, for one).
type StatusCoder interface{ StatusCode() int }

// ClassifyOutbound maps the error of an outbound call to a class and its
// fixed sentence. A nil error has the zero value.
//
// Order matters: a refusal or a failed lookup is one class whatever else
// the error wraps (a lookup that timed out is not a "timeout": that would
// tell a slow internal resolver apart from a missing name), and a
// certificate error is known before a generic network error.
func ClassifyOutbound(err error) OutboundFailure {
	if err == nil {
		return OutboundFailure{}
	}
	k := classifyOutbound(err)
	return OutboundFailure{Kind: k, Message: OutboundMessage(k)}
}

func classifyOutbound(err error) OutboundKind {
	var dnsErr *net.DNSError
	if errors.Is(err, ErrBlockedDestination) || errors.Is(err, ErrUnresolvable) || errors.As(err, &dnsErr) {
		return OutboundUnreachable
	}
	if isCertificateError(err) {
		return OutboundCertificate
	}
	if isTimeout(err) {
		return OutboundTimeout
	}
	// A proxy's answer to CONNECT is not the destination's: no connection was
	// made, whatever status the proxy used.
	var refused *ProxyRefusedError
	if errors.Is(err, ErrRouteHeld) {
		return OutboundUnreachable
	}
	var proxyDown *ProxyUnreachableError
	if errors.As(err, &refused) || errors.As(err, &proxyDown) {
		return OutboundUnreachable
	}
	if status, ok := outboundStatus(err); ok {
		return KindForStatus(status)
	}
	if isConnectionError(err) {
		return OutboundUnreachable
	}
	return OutboundFailed
}

// KindForStatus maps an unexpected HTTP status to a class.
func KindForStatus(status int) OutboundKind {
	switch {
	case status == 401 || status == 403:
		return OutboundAuth
	case status == 404 || status == 410:
		return OutboundNotFound
	case status == 429:
		return OutboundRateLimited
	case status >= 500:
		return OutboundServerError
	}
	return OutboundBadAnswer
}

// IsConnectionFailure reports a failure to talk to the server at all (the
// classes Unreachable, Timeout and Certificate): the failures whose text is
// most likely to name an address. A caller that words its own domain
// errors replaces at least these.
func IsConnectionFailure(err error) bool {
	if err == nil {
		return false
	}
	switch classifyOutbound(err) {
	case OutboundUnreachable, OutboundTimeout, OutboundCertificate:
		return true
	}
	return false
}

func outboundStatus(err error) (int, bool) {
	var us *UpstreamStatusError
	if errors.As(err, &us) {
		return us.Status, true
	}
	var sc StatusCoder
	if errors.As(err, &sc) {
		return sc.StatusCode(), true
	}
	return 0, false
}

func isCertificateError(err error) bool {
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &certErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) ||
		errors.As(err, &invalid)
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isConnectionError(err error) bool {
	var opErr *net.OpError
	var urlErr *url.Error
	var recErr tls.RecordHeaderError
	var alertErr tls.AlertError
	if errors.As(err, &opErr) || errors.As(err, &urlErr) || errors.As(err, &recErr) || errors.As(err, &alertErr) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	// The guard's own wrapper ("ssrf guard: ...") and its redirect refusals.
	msg := err.Error()
	return strings.HasPrefix(msg, "ssrf guard:") || strings.Contains(msg, "redirect from https to http refused") ||
		strings.Contains(msg, "stopped after too many redirects")
}

// Fixed words of a refused destination, for a URL check before any call.
const (
	// RefusedHostMessage: the host name does not resolve, or resolves to an
	// address the outbound policy does not allow. One sentence for both on
	// purpose (see OutboundUnreachable).
	RefusedHostMessage = "The platform could not use this address: the name was not found, or it leads to a network the platform may not reach. " +
		"Check the spelling. If it is right, ask your platform administrator to check Outbound connections and Private networks."
	// RefusedAddressMessage: a typed IP address in a blocked range. The caller
	// typed it, so naming the reason tells nothing new.
	RefusedAddressMessage = "internal IP addresses are not allowed"
	// RefusedURLMessage: anything else CheckDestination refuses.
	RefusedURLMessage = "invalid URL format"
)

// DestinationRefusal words a refusal of CheckDestination or the
// guarded dialer for the host that was checked. It never distinguishes a
// name that does not resolve from one that resolves to a blocked address.
func DestinationRefusal(err error, host string) string {
	h := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrBlockedDestination) && net.ParseIP(h) != nil:
		return RefusedAddressMessage
	case errors.Is(err, ErrBlockedDestination), errors.Is(err, ErrUnresolvable):
		return RefusedHostMessage
	}
	return RefusedURLMessage
}
