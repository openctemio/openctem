package jobs

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type sentInvite struct {
	to, token, tenant string
	left              time.Duration
}

type fakeSender struct {
	sent []sentInvite
	err  error
}

func (f *fakeSender) SendTeamInvitationEmail(_ context.Context, to, _, _, token string, left time.Duration, tenantID ...string) error {
	f.sent = append(f.sent, sentInvite{to: to, token: token, tenant: tenantID[0], left: left})
	return f.err
}

type fakeMailRecorder struct {
	tokens []string
	err    error
}

func (f *fakeMailRecorder) RecordInvitationMailAccepted(_ context.Context, _, _ shared.ID, tokenHash string) error {
	f.tokens = append(f.tokens, tokenHash)
	return f.err
}

func testCipher(t *testing.T) crypto.Encryptor {
	t.Helper()
	c, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The raw link token is sealed in the job (the database otherwise holds only
// its hash) and opened only by the handler, which sends to the job's tenant.
func TestInvitationEmailJob_SealedAndSent(t *testing.T) {
	enc := testCipher(t)
	tenantID, invitationID := shared.NewID(), shared.NewID()
	job, err := NewInvitationEmailJobs(enc).TeamInvitationJob(tenant.TeamInvitationJobPayload{
		RecipientEmail: "invitee@example.com", InviterName: "A", TeamName: "T", Token: "raw-token-123",
		ExpiresIn: time.Hour, InvitationID: invitationID.String(), TenantID: tenantID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.Kind != durablejob.KindInvitationEmail || job.TenantID != tenantID || job.SubjectID != invitationID {
		t.Fatalf("job = %+v", job)
	}
	if strings.Contains(job.Payload, "raw-token-123") || strings.Contains(job.Payload, "invitee@example.com") {
		t.Fatal("payload is not sealed")
	}

	sender, rec := &fakeSender{}, &fakeMailRecorder{}
	if err := InvitationEmailHandler(sender, enc, rec, logger.NewNop())(context.Background(), durablejob.Claimed{Job: job}); err != nil {
		t.Fatal(err)
	}
	if len(sender.sent) != 1 || sender.sent[0].token != "raw-token-123" || sender.sent[0].tenant != tenantID.String() ||
		sender.sent[0].left <= 0 || sender.sent[0].left > time.Hour {
		t.Fatalf("sent %+v", sender.sent)
	}
	if len(rec.tokens) != 1 || rec.tokens[0] != crypto.HashToken("raw-token-123") {
		t.Fatalf("accepted mail recorded as %v, want the hash of the mailed token", rec.tokens)
	}
}

// Only an accepted mail is recorded. A refusal carries one of a few reasons:
// an unknown server name and a private address must not be told apart.
func TestInvitationEmailJob_RecordsOnlyAccepted(t *testing.T) {
	enc := testCipher(t)
	job, err := NewInvitationEmailJobs(enc).TeamInvitationJob(tenant.TeamInvitationJobPayload{
		RecipientEmail: "invitee@example.com", Token: "t", ExpiresIn: time.Hour,
		InvitationID: shared.NewID().String(), TenantID: shared.NewID().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	run := func(sendErr, recErr error) (int, error) {
		rec := &fakeMailRecorder{err: recErr}
		err := InvitationEmailHandler(&fakeSender{err: sendErr}, enc, rec, logger.NewNop())(context.Background(), durablejob.Claimed{Job: job})
		return len(rec.tokens), err
	}

	if n, err := run(email.ErrNotConfigured, nil); err != nil || n != 0 {
		t.Fatalf("no mail server: err %v, %d records; want done and nothing recorded", err, n)
	}
	// The mail left: a retry would send it twice.
	if n, err := run(nil, errors.New("database away")); err != nil || n != 1 {
		t.Fatalf("record failed: err %v, %d records", err, n)
	}

	for _, tc := range []struct {
		name string
		err  error
		want tenantdom.InvitationMailReason
	}{
		{"unknown name", fmt.Errorf("dial: %w", httpsec.ErrUnresolvable), tenantdom.InvitationMailUnreachable},
		{"private address", errors.New("smtp host rejected: 10.0.0.5"), tenantdom.InvitationMailUnreachable},
		{"unknown authority", x509.UnknownAuthorityError{}, tenantdom.InvitationMailCertificate},
		{"sign in", fmt.Errorf("authentication failed: %w", &textproto.Error{Code: 535, Msg: "5.7.8 bad credentials"}), tenantdom.InvitationMailSignInRefused},
		{"anything else", errors.New("strange"), tenantdom.InvitationMailFailed},
	} {
		n, err := run(tc.err, nil)
		if err == nil || n != 0 {
			t.Fatalf("%s: err %v, %d records", tc.name, err, n)
		}
		got := tenantdom.InvitationMailRecord{JobStatus: "pending", JobError: err.Error()}.Result()
		if got.State != tenantdom.InvitationMailRefused || got.Reason != tc.want {
			t.Errorf("%s: %+v, want refused %s", tc.name, got, tc.want)
		}
	}
}

// An expired invitation, or a payload sealed under another key, is given up.
func TestInvitationEmailJob_PermanentFailures(t *testing.T) {
	enc := testCipher(t)
	job, err := NewInvitationEmailJobs(enc).TeamInvitationJob(tenant.TeamInvitationJobPayload{
		RecipientEmail: "invitee@example.com", Token: "t", ExpiresIn: -time.Minute,
		InvitationID: shared.NewID().String(), TenantID: shared.NewID().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sender := &fakeSender{}
	rec := &fakeMailRecorder{}
	h := InvitationEmailHandler(sender, enc, rec, logger.NewNop())
	var perm interface{ Permanent() bool }
	if err := h(context.Background(), durablejob.Claimed{Job: job}); !errors.As(err, &perm) || !perm.Permanent() {
		t.Fatalf("expired invitation: %v", err)
	}
	other, _ := crypto.NewCipher([]byte("fedcba9876543210fedcba9876543210"))
	if err := InvitationEmailHandler(sender, other, rec, logger.NewNop())(context.Background(), durablejob.Claimed{Job: job}); !errors.As(err, &perm) {
		t.Fatalf("foreign key payload: %v", err)
	}
	if len(sender.sent) != 0 {
		t.Fatalf("sent %+v", sender.sent)
	}
}

type fakeSyncer struct{ tenant, finding shared.ID }

func (f *fakeSyncer) SyncFindingStatus(_ context.Context, tenantID, findingID shared.ID) error {
	f.tenant, f.finding = tenantID, findingID
	return nil
}

func TestStatusSyncHandler_UsesTheJobsTenant(t *testing.T) {
	s := &fakeSyncer{}
	j := durablejob.Claimed{Job: durablejob.Job{Kind: durablejob.KindJiraStatusSync, TenantID: shared.NewID(), SubjectID: shared.NewID()}}
	if err := StatusSyncHandler(s)(context.Background(), j); err != nil || s.tenant != j.TenantID || s.finding != j.SubjectID {
		t.Fatalf("synced %s/%s (%v)", s.tenant, s.finding, err)
	}
}
