package tenant

import "strings"

// What became of an invitation's e-mail (docs/specs/invitation-mail-result.md).

// InvitationMailState is the state of the e-mail of the current invitation link.
type InvitationMailState string

// The states. HandedOver is said only from the record the worker writes after
// the mail server accepted the message; a missing record is Unknown.
const (
	InvitationMailSending       InvitationMailState = "sending"
	InvitationMailHandedOver    InvitationMailState = "handed_over"
	InvitationMailRefused       InvitationMailState = "refused"
	InvitationMailGivenUp       InvitationMailState = "given_up"
	InvitationMailNotConfigured InvitationMailState = "not_configured"
	InvitationMailUnknown       InvitationMailState = "unknown"
)

// InvitationMailReason is why a mail server did not take an invitation, in the
// few words an organization may see. An organization can set its own mail
// server, so a finer reason would let it explore the network: an unknown name,
// a private address and a closed port are all "unreachable".
type InvitationMailReason string

// The reasons.
const (
	InvitationMailUnreachable    InvitationMailReason = "unreachable"
	InvitationMailSignInRefused  InvitationMailReason = "sign_in_refused"
	InvitationMailCertificate    InvitationMailReason = "certificate"
	InvitationMailMessageRefused InvitationMailReason = "message_refused"
	InvitationMailFailed         InvitationMailReason = "failed"
)

const invitationMailReasonSeparator = ": "

// Tag puts the reason in front of an error text that is stored with the job.
func (r InvitationMailReason) Tag(text string) string {
	return string(r) + invitationMailReasonSeparator + text
}

// invitationMailReasonOf reads the reason of a stored error. Text without a
// known reason is "failed": the text itself is for the log, never an answer.
func invitationMailReasonOf(stored string) InvitationMailReason {
	code, _, _ := strings.Cut(stored, invitationMailReasonSeparator)
	switch r := InvitationMailReason(code); r {
	case InvitationMailUnreachable, InvitationMailSignInRefused, InvitationMailCertificate, InvitationMailMessageRefused:
		return r
	}
	return InvitationMailFailed
}

// InvitationMailRecord is what is stored about the e-mail.
type InvitationMailRecord struct {
	// Accepted: the mail server accepted the e-mail of the current token.
	Accepted bool
	// JobStatus and JobError are the newest e-mail job's ("" when none).
	JobStatus string
	JobError  string
}

// InvitationMailResult is the state and, after a refusal, its reason.
type InvitationMailResult struct {
	State  InvitationMailState
	Reason InvitationMailReason
}

// Result reads the record. No acceptance and no job is Unknown, never success.
func (r InvitationMailRecord) Result() InvitationMailResult {
	switch {
	case r.Accepted:
		return InvitationMailResult{State: InvitationMailHandedOver}
	case r.JobStatus == "dead":
		return InvitationMailResult{State: InvitationMailGivenUp, Reason: invitationMailReasonOf(r.JobError)}
	case r.JobStatus == "pending" && r.JobError != "":
		return InvitationMailResult{State: InvitationMailRefused, Reason: invitationMailReasonOf(r.JobError)}
	case r.JobStatus != "":
		return InvitationMailResult{State: InvitationMailSending}
	}
	return InvitationMailResult{State: InvitationMailUnknown}
}
