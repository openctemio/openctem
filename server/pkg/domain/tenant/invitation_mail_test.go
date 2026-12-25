package tenant

import "testing"

func TestInvitationMailRecord_Result(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rec    InvitationMailRecord
		state  InvitationMailState
		reason InvitationMailReason
	}{
		{"nothing stored is never success", InvitationMailRecord{}, InvitationMailUnknown, ""},
		{"accepted", InvitationMailRecord{Accepted: true}, InvitationMailHandedOver, ""},
		{"accepted wins over an older send that ended later",
			InvitationMailRecord{Accepted: true, JobStatus: "dead", JobError: "unreachable: x"}, InvitationMailHandedOver, ""},
		{"queued", InvitationMailRecord{JobStatus: "pending"}, InvitationMailSending, ""},
		{"running", InvitationMailRecord{JobStatus: "processing", JobError: "unreachable: x"}, InvitationMailSending, ""},
		{"refused", InvitationMailRecord{JobStatus: "pending", JobError: "sign_in_refused: 535 no"}, InvitationMailRefused, InvitationMailSignInRefused},
		{"given up", InvitationMailRecord{JobStatus: "dead", JobError: "certificate: x509"}, InvitationMailGivenUp, InvitationMailCertificate},
		{"text without a reason stays in the log", InvitationMailRecord{JobStatus: "dead", JobError: "dial mail.internal: refused"}, InvitationMailGivenUp, InvitationMailFailed},
	} {
		if got := tc.rec.Result(); got.State != tc.state || got.Reason != tc.reason {
			t.Errorf("%s: %+v, want %s %q", tc.name, got, tc.state, tc.reason)
		}
	}
}
