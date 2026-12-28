package adminnotice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Outcomes of one delivery. They are fixed words: the receiver's own text is
// never stored or shown.
const (
	CodeAccepted     = "accepted"
	CodeNameNotFound = "name_not_found"
	CodeNotAllowed   = "not_allowed"
	CodeRefused      = "refused"
	CodeCertificate  = "certificate"
	CodeTooSlow      = "too_slow"
	CodeLimited      = "limited"
	// CodeRejected: the receiver answered with an error (Status).
	CodeRejected = "rejected"
	// CodeSignIn: the mail server refused the sign-in.
	CodeSignIn = "sign_in"
	// CodeAddressRefused: the mail server refused the sender or a recipient.
	CodeAddressRefused = "address_refused"
	CodeFailed         = "failed"
)

// DeliveryError is a message that was not accepted.
type DeliveryError struct {
	Code string
	// Status is the HTTP status of the answer, if there was one.
	Status int
	// Err is the error to match, never shown.
	Err error
}

func (e *DeliveryError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("the message was not accepted: %s (HTTP %d)", e.Code, e.Status)
	}
	return "the message was not accepted: " + e.Code
}

func (e *DeliveryError) Unwrap() error { return e.Err }

// Outcome is the fixed word, and the HTTP status, for err.
func Outcome(err error) (code string, status int) {
	if err == nil {
		return CodeAccepted, 0
	}
	var d *DeliveryError
	if errors.As(err, &d) {
		return d.Code, d.Status
	}
	return CodeFailed, 0
}

// ConnectionCode names why a server could not be reached.
func ConnectionCode(err error) string {
	var (
		dns  *net.DNSError
		op   *net.OpError
		ne   net.Error
		cert *tls.CertificateVerificationError
		ua   x509.UnknownAuthorityError
		host x509.HostnameError
		inv  x509.CertificateInvalidError
		rec  tls.RecordHeaderError
	)
	switch {
	case errors.Is(err, httpsec.ErrBlockedDestination):
		return CodeNotAllowed
	case errors.Is(err, httpsec.ErrUnresolvable), errors.As(err, &dns) && !dns.IsTimeout:
		return CodeNameNotFound
	case errors.As(err, &cert), errors.As(err, &ua), errors.As(err, &host), errors.As(err, &inv), errors.As(err, &rec):
		return CodeCertificate
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return CodeTooSlow
	case errors.As(err, &op):
		return CodeRefused
	}
	return CodeFailed
}
