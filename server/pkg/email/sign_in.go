package email

import (
	"errors"
	"net/smtp"
	"slices"
	"strings"
)

// Signing in to a mail server with a user name and a password.
//
// PLAIN is used when the server offers it, else LOGIN: Microsoft 365 and many
// internal Exchange servers offer only LOGIN. Both send the password as it
// is, so neither is used without TLS (except to a relay on this machine), and
// the list of methods is the one the server gives after TLS: the earlier one
// can be changed on the way.

// ErrSignInNeedsTLS means that the credentials were not sent, because the
// connection to the mail server is not encrypted.
var ErrSignInNeedsTLS = errors.New("the user name and password were not sent, because the connection is not encrypted: turn on TLS or STARTTLS")

// SignInMethodError means that the mail server offers no sign-in method this
// client can use. Nothing was sent.
type SignInMethodError struct {
	// Offered are the methods the server names, only those in knownMethods:
	// the list is shown to people, and the server chooses its text.
	Offered []string
}

// Error implements error.
func (e *SignInMethodError) Error() string {
	if len(e.Offered) == 0 {
		return "the mail server does not offer sign-in on this connection: use its submission port, usually 587 with STARTTLS, " +
			"or clear the user name and password if it accepts mail from this platform without them"
	}
	return "the mail server offers only " + e.Methods() + " sign-in, which is not supported: " +
		"allow sign-in with a user name and password (PLAIN or LOGIN) for this mailbox, or use another mail server"
}

// Methods is the offered list as text, "" when the server offers none.
func (e *SignInMethodError) Methods() string { return strings.Join(e.Offered, ", ") }

const (
	methodPlain = "PLAIN"
	methodLogin = "LOGIN"
)

// knownMethods are the SASL mechanisms mail servers offer.
var knownMethods = []string{
	methodPlain, methodLogin, "XOAUTH2", "OAUTHBEARER", "CRAM-MD5", "DIGEST-MD5", "NTLM", "GSSAPI", "GSS-SPNEGO",
	"EXTERNAL", "SCRAM-SHA-1", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS",
}

// signIn signs in to the server with the best method it offers. One method is
// tried: another attempt with the same password would count as a second
// failed sign-in and could lock the mailbox.
func signIn(client *smtp.Client, host, user, password string) error {
	if _, encrypted := client.TLSConnectionState(); !encrypted && !isLoopbackName(host) {
		return ErrSignInNeedsTLS
	}
	var offered []string
	if ok, list := client.Extension("AUTH"); ok {
		for _, m := range strings.Fields(strings.ToUpper(list)) {
			if slices.Contains(knownMethods, m) && !slices.Contains(offered, m) {
				offered = append(offered, m)
			}
		}
	}
	switch {
	case slices.Contains(offered, methodPlain):
		return client.Auth(smtp.PlainAuth("", user, password, host))
	case slices.Contains(offered, methodLogin):
		return client.Auth(&loginAuth{user: user, password: password, host: host})
	}
	return &SignInMethodError{Offered: offered}
}

// isLoopbackName is the rule of net/smtp's PlainAuth for a relay on this machine.
func isLoopbackName(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// loginAuth is the LOGIN mechanism: the server asks for the user name, then
// for the password. The questions' text differs between servers, so their
// order counts, and a third question gets no answer.
type loginAuth struct {
	user, password, host string
	asked                int
}

// Start implements smtp.Auth, with the checks of smtp.PlainAuth.
func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !isLoopbackName(server.Name) {
		return "", nil, ErrSignInNeedsTLS
	}
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	return methodLogin, nil, nil
}

// Next implements smtp.Auth.
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.asked++
	switch a.asked {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("unexpected question from the mail server")
}
