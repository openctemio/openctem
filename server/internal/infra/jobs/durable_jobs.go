package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Handlers of the durable jobs (server/docs/architecture/durable-jobs.md). The
// controller in internal/infra/controller runs them; a handler error that
// reports Permanent() true is not retried.

// StatusSyncer pushes a finding's current status to its linked ticket. It is
// ticketing.JiraSyncService / GitHubTicketService.SyncFindingStatus, which
// resolve the tenant's integration, no-op when the tenant did not opt in or
// the finding is not linked, and are idempotent (they push the status the
// finding has now).
type StatusSyncer interface {
	SyncFindingStatus(ctx context.Context, tenantID, findingID shared.ID) error
}

// StatusSyncHandler runs a jira_status_sync or github_status_sync job.
func StatusSyncHandler(syncer StatusSyncer) func(context.Context, durablejob.Claimed) error {
	return func(ctx context.Context, j durablejob.Claimed) error {
		return syncer.SyncFindingStatus(ctx, j.TenantID, j.SubjectID)
	}
}

// CIRejudger re-judges the CI runs a decision may reopen (cirun.Service).
type CIRejudger interface {
	Rejudge(ctx context.Context, req cirunapp.RejudgeRequest) (cirunapp.RejudgeResult, error)
}

// CIRejudgeHandler runs a ci_rejudge job. The tenant is the job row's
// (written from the decision's own authenticated tenant), never the
// payload's. A payload that cannot be read is not retried; a re-judge error
// is (the code host may answer later).
func CIRejudgeHandler(r CIRejudger) func(context.Context, durablejob.Claimed) error {
	return func(ctx context.Context, j durablejob.Claimed) error {
		req, err := cirunapp.ParseRejudgeJob(j)
		if err != nil {
			return permanentError{err}
		}
		_, err = r.Rejudge(ctx, req)
		return err
	}
}

// invitationEmailPayload is the sealed payload of an invitation_email job.
type invitationEmailPayload struct {
	RecipientEmail string    `json:"recipient_email"`
	InviterName    string    `json:"inviter_name"`
	TeamName       string    `json:"team_name"`
	Token          string    `json:"token"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// permanentError is an error a retry cannot fix.
type permanentError struct{ err error }

func (e permanentError) Error() string   { return e.err.Error() }
func (e permanentError) Unwrap() error   { return e.err }
func (e permanentError) Permanent() bool { return true }

// InvitationEmailJobs builds invitation e-mail jobs (tenant.EmailJobEnqueuer).
// The payload carries the raw link token, which the database otherwise only
// holds as a hash, so it is sealed with the application encryption key.
type InvitationEmailJobs struct {
	enc crypto.Encryptor
}

// NewInvitationEmailJobs creates the builder.
func NewInvitationEmailJobs(enc crypto.Encryptor) *InvitationEmailJobs {
	return &InvitationEmailJobs{enc: enc}
}

var _ tenant.EmailJobEnqueuer = (*InvitationEmailJobs)(nil)

// TeamInvitationJob seals the e-mail data into a job.
func (b *InvitationEmailJobs) TeamInvitationJob(p tenant.TeamInvitationJobPayload) (durablejob.Job, error) {
	tenantID, err := shared.IDFromString(p.TenantID)
	if err != nil {
		return durablejob.Job{}, fmt.Errorf("invitation email job: tenant id: %w", err)
	}
	invitationID, err := shared.IDFromString(p.InvitationID)
	if err != nil {
		return durablejob.Job{}, fmt.Errorf("invitation email job: invitation id: %w", err)
	}
	if b.enc == nil {
		return durablejob.Job{}, errors.New("invitation email job: no encryptor")
	}
	data, err := json.Marshal(invitationEmailPayload{
		RecipientEmail: p.RecipientEmail, InviterName: p.InviterName, TeamName: p.TeamName,
		Token: p.Token, ExpiresAt: time.Now().Add(p.ExpiresIn).UTC(),
	})
	if err != nil {
		return durablejob.Job{}, fmt.Errorf("invitation email job: %w", err)
	}
	sealed, err := b.enc.EncryptString(string(data))
	if err != nil {
		return durablejob.Job{}, fmt.Errorf("invitation email job: seal: %w", err)
	}
	return durablejob.Job{Kind: durablejob.KindInvitationEmail, TenantID: tenantID, SubjectID: invitationID, Payload: sealed}, nil
}

// InvitationSender sends the invitation e-mail (*auth.EmailService).
type InvitationSender interface {
	SendTeamInvitationEmail(ctx context.Context, recipientEmail, inviterName, teamName, token string, expiresIn time.Duration, tenantID ...string) error
}

// InvitationMailRecorder records that the mail server accepted the e-mail of
// an invitation, only while the invitation still has the token that was mailed.
type InvitationMailRecorder interface {
	RecordInvitationMailAccepted(ctx context.Context, tenantID, invitationID shared.ID, tokenHash string) error
}

// reasonedError puts the reason an organization may see in front of the error
// text, which is stored with the job (docs/specs/invitation-mail-result.md).
type reasonedError struct {
	reason tenantdom.InvitationMailReason
	err    error
}

func (e reasonedError) Error() string { return e.reason.Tag(e.err.Error()) }
func (e reasonedError) Unwrap() error { return e.err }

// invitationMailReason collapses why a send failed. An unknown server name and
// an address the platform may not connect to are one answer on purpose: the
// organization chooses the server and could otherwise explore the network.
func invitationMailReason(err error) tenantdom.InvitationMailReason {
	switch email.ClassifySendError(err) {
	case email.ReasonHostNotFound, email.ReasonHostRejected, email.ReasonConnectFailed, email.ReasonTimeout:
		return tenantdom.InvitationMailUnreachable
	case email.ReasonAuthFailed, email.ReasonAuthRequired, email.ReasonAuthNeedsTLS, email.ReasonAuthNotOffered, email.ReasonAuthMethod:
		return tenantdom.InvitationMailSignInRefused
	case email.ReasonUnknownAuthority, email.ReasonHostnameMismatch, email.ReasonCertInvalid, email.ReasonTLSFailed:
		return tenantdom.InvitationMailCertificate
	case email.ReasonSenderRejected, email.ReasonRelayDenied:
		return tenantdom.InvitationMailMessageRefused
	}
	return tenantdom.InvitationMailFailed
}

// InvitationEmailHandler runs an invitation_email job: it opens the sealed
// payload, sends the e-mail through the tenant's SMTP (or the platform's) and
// records that the mail server accepted it. An expired invitation or an
// unreadable payload is not retried; without a mail server nothing is sent and
// nothing is recorded.
func InvitationEmailHandler(sender InvitationSender, enc crypto.Encryptor, rec InvitationMailRecorder, log *logger.Logger) func(context.Context, durablejob.Claimed) error {
	return func(ctx context.Context, j durablejob.Claimed) error {
		plain, err := enc.DecryptString(j.Payload)
		if err != nil {
			return permanentError{fmt.Errorf("open invitation email payload: %w", err)}
		}
		var p invitationEmailPayload
		if err := json.Unmarshal([]byte(plain), &p); err != nil {
			return permanentError{fmt.Errorf("decode invitation email payload: %w", err)}
		}
		left := time.Until(p.ExpiresAt)
		if left <= 0 {
			return permanentError{errors.New("invitation expired before its e-mail was sent")}
		}
		err = sender.SendTeamInvitationEmail(ctx, p.RecipientEmail, p.InviterName, p.TeamName, p.Token, left, j.TenantID.String())
		if errors.Is(err, email.ErrNotConfigured) {
			return nil
		}
		if err != nil {
			return reasonedError{reason: invitationMailReason(err), err: err}
		}
		if err := rec.RecordInvitationMailAccepted(ctx, j.TenantID, j.SubjectID, crypto.HashToken(p.Token)); err != nil {
			// The mail left. A retry would mail it twice, so the result stays
			// "not known".
			log.Error("invitation e-mail was accepted but not recorded", "invitation_id", j.SubjectID.String(), "error", err)
		}
		return nil
	}
}
