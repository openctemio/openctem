package email

import (
	"errors"
	"net/textproto"
	"regexp"
	"slices"
)

// ErrRecipientRefused: the mail server works, and does not take mail for this
// address (unknown, closed or full mailbox). Every other failure to send
// concerns the server, the sign-in or the sender, so every recipient.
var ErrRecipientRefused = errors.New("email: the mail server refused the recipient")

// recipientError marks the error of a send as ErrRecipientRefused. Its text
// and cause stay as they are (ClassifySendError reads them).
type recipientError struct{ err error }

func (e *recipientError) Error() string   { return e.err.Error() }
func (e *recipientError) Unwrap() []error { return []error{ErrRecipientRefused, e.err} }

// enhancedCode is the class.subject.detail status some servers put before
// their text (RFC 3463).
var enhancedCode = regexp.MustCompile(`^[45]\.(\d{1,3})\.(\d{1,3})\b`)

// recipientCodes are replies to RCPT TO that speak of the mailbox (RFC 5321).
// 421 (closing) and 554 (no such service, relaying denied) speak of the server.
var recipientCodes = []int{450, 452, 550, 551, 552, 553}

// recipientRefused reports whether a reply is about the one recipient. The
// enhanced status decides when there is one: x.1 is an address and x.2 a
// mailbox, except x.1.7 and x.1.8, which are the sender's; anything else, such
// as x.7 (policy: relaying denied), is not. Without it, only a mailbox code in
// reply to RCPT TO is.
func recipientRefused(err error, atRcpt bool) bool {
	var reply *textproto.Error
	if !errors.As(err, &reply) {
		return false
	}
	if m := enhancedCode.FindStringSubmatch(reply.Msg); m != nil {
		return m[1] == "2" || (m[1] == "1" && m[2] != "7" && m[2] != "8")
	}
	return atRcpt && slices.Contains(recipientCodes, reply.Code)
}
