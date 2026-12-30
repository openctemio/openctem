package mcpoauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Write-tool confirmation (RFC-062 §10). A write tool called through an MCP
// connection does nothing until the person the connection belongs to
// approves the exact action in the OpenCTEM web UI, outside the AI
// application: a compromised or prompt-injected agent can answer an
// in-client prompt, but it cannot sign in as the person. The confirmation
// is bound to the connection, the tool and a digest of the arguments, lives
// the time in ConfirmationTTL for the answer and, once confirmed,
// ConfirmationUseTTL for its one use.

// ConfirmPagePath is the web page that shows a confirmation.
const ConfirmPagePath = "/mcp/confirm/"

// ErrConfirmationsUnavailable means the service was built without the store.
var ErrConfirmationsUnavailable = errors.New("write confirmations are not available")

// maxSummaryChars bounds the text shown to the person, in characters, as the
// table counts them.
const maxSummaryChars = 12000

// ArgsDigest is the SHA-256 of the canonical JSON of a tool's arguments
// without confirmation_id (map keys are sorted by encoding/json).
func ArgsDigest(tool string, args map[string]any) string {
	clean := make(map[string]any, len(args))
	for k, v := range args {
		if k != "confirmation_id" {
			clean[k] = v
		}
	}
	b, _ := json.Marshal(map[string]any{"tool": tool, "args": clean})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PendingConfirmation is what a write tool returns before it runs.
type PendingConfirmation struct {
	ID  string
	URL string
	// EndsIn is how long the person has left to answer.
	EndsIn time.Duration
}

func (s *Service) confirmationURL(id shared.ID) string {
	return s.endpoints.Issuer + ConfirmPagePath + id.String()
}

// RequestConfirmation records a write action waiting for the person's
// approval and returns where to approve it. Only a connection made by a
// person (an OAuth principal) can ask: there is nobody to confirm for an
// API key.
func (s *Service) RequestConfirmation(ctx context.Context, p *Principal, tool, digest, summary string, actor Actor) (*PendingConfirmation, error) {
	return s.RequestConfirmationWith(ctx, p, tool, digest, summary, nil, actor)
}

// SummaryMessage is a confirmation summary as a stable code and typed
// values (see mcpoauth.Confirmation.SummaryCode).
type SummaryMessage struct {
	Code   string
	Params map[string]any
}

// maxSummaryParamsBytes bounds the stored values. The longest text a write
// tool takes (4000 characters) fits in every script; the table allows 32 KiB.
const maxSummaryParamsBytes = 28 * 1024

var summaryCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$`)

// check refuses a message that cannot be stored whole.
func (m *SummaryMessage) check() error {
	if len(m.Code) > 96 || !summaryCodePattern.MatchString(m.Code) || len(m.Params) == 0 {
		return fmt.Errorf("%w: the change cannot be described to the person who confirms it", shared.ErrValidation)
	}
	// Measured without the HTML escapes of json.Marshal, which the column
	// does not keep: "<" would count six times.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m.Params); err != nil {
		return fmt.Errorf("%w: the change cannot be described to the person who confirms it", shared.ErrValidation)
	}
	if b.Len() > maxSummaryParamsBytes {
		return errSummaryTooLong
	}
	return nil
}

// errSummaryTooLong refuses an action the confirmation page could not show
// whole. Nothing is ever cut: the person would approve what they cannot read.
var errSummaryTooLong = fmt.Errorf("%w: the text is too long to be shown whole to the person who confirms it; send a shorter one", shared.ErrValidation)

// RequestConfirmationWith is RequestConfirmation with the summary also as a
// message code and values, which the page needs to offer Confirm. An action
// whose text or values do not fit is refused with shared.ErrValidation. Asked
// again while the person has not answered, it returns the same confirmation.
func (s *Service) RequestConfirmationWith(ctx context.Context, p *Principal, tool, digest, summary string, msg *SummaryMessage, actor Actor) (*PendingConfirmation, error) {
	if s.confirmations == nil {
		return nil, ErrConfirmationsUnavailable
	}
	if p == nil {
		return nil, mcpoauth.ErrConfirmationRequired
	}
	// What the person approves must be what is stored: no bidi, zero-width or
	// tag characters can make the page read differently from the text.
	summary = safetext.Clean(summary)
	if utf8.RuneCountInString(summary) > maxSummaryChars {
		return nil, errSummaryTooLong
	}
	if msg != nil {
		if err := msg.check(); err != nil {
			return nil, err
		}
	}
	now := s.now()
	c := &mcpoauth.Confirmation{
		ID:         shared.NewID(),
		TenantID:   shared.MustIDFromString(p.TenantID),
		GrantID:    shared.MustIDFromString(p.GrantID),
		UserID:     shared.MustIDFromString(p.UserID),
		Tool:       tool,
		ArgsDigest: digest,
		Summary:    summary,
		CreatedAt:  now,
		ExpiresAt:  now.Add(mcpoauth.ConfirmationTTL),
	}
	if msg != nil {
		c.SummaryCode, c.SummaryParams = msg.Code, msg.Params
	}
	created, err := s.confirmations.CreateConfirmation(ctx, c)
	if le := (*mcpoauth.ConfirmationLimitError)(nil); errors.As(err, &le) {
		for i := range le.Waiting {
			le.Waiting[i].URL = s.confirmationURL(le.Waiting[i].ID)
		}
	}
	if err != nil {
		return nil, err
	}
	pending := &PendingConfirmation{ID: c.ID.String(), URL: s.confirmationURL(c.ID), EndsIn: c.ExpiresAt.Sub(now)}
	if !created {
		return pending, nil
	}
	s.logAudit(ctx, p.TenantID, p.UserID, actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPActionRequested, auditdom.ResourceTypeMCPGrant, c.ID.String()).
			WithResourceName(tool).
			WithMessage(p.ClientName+" asked to run "+tool+"; waiting for confirmation").
			WithMetadata("tool", tool).
			WithMetadata("grant_id", p.GrantID).
			WithMetadata("client_id", p.ClientID))
	return pending, nil
}

// UseConfirmation consumes the approved confirmation of this exact action;
// anything else is mcpoauth.ErrConfirmationRequired.
func (s *Service) UseConfirmation(ctx context.Context, p *Principal, id, tool, digest string) error {
	if s.confirmations == nil {
		return ErrConfirmationsUnavailable
	}
	cid, err := shared.IDFromString(id)
	if p == nil || err != nil {
		return mcpoauth.ErrConfirmationRequired
	}
	return s.confirmations.UseConfirmation(ctx, shared.MustIDFromString(p.TenantID), shared.MustIDFromString(p.GrantID),
		cid, tool, digest, s.now())
}

// ConfirmationView is a confirmation as the web page shows it.
type ConfirmationView struct {
	ID         string
	Tool       string
	Summary    string
	ClientName string
	Status     mcpoauth.ConfirmationStatus
	Expired    bool
	ExpiresAt  time.Time
	// SummaryCode and SummaryParams: the summary as a code and values
	// (empty on older rows).
	SummaryCode   string
	SummaryParams map[string]any
}

// GetConfirmation returns a confirmation of the signed-in user in the
// session's organization; anyone else's is not found.
func (s *Service) GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*ConfirmationView, error) {
	if s.confirmations == nil {
		return nil, ErrConfirmationsUnavailable
	}
	c, err := s.confirmations.GetConfirmation(ctx, tenantID, userID, id)
	if err != nil {
		return nil, err
	}
	return &ConfirmationView{
		// Cleaned again on the way out: rows written before the clean on
		// write, and the client name (a registered metadata document), are
		// shown to the person too.
		ID: c.ID.String(), Tool: c.Tool, Summary: safetext.Clean(c.Summary), ClientName: safetext.SingleLine(c.ClientName, 200), Status: c.Status,
		SummaryCode: c.SummaryCode, SummaryParams: c.SummaryParams,
		Expired: !s.now().Before(c.ExpiresAt), ExpiresAt: c.ExpiresAt,
	}, nil
}

// ConfirmationStatus is GetConfirmation for the application that asked for
// it: another connection's confirmation, also of the same person, is not
// found.
func (s *Service) ConfirmationStatus(ctx context.Context, p *Principal, id string) (*ConfirmationView, error) {
	if s.confirmations == nil {
		return nil, ErrConfirmationsUnavailable
	}
	cid, err := shared.IDFromString(id)
	if p == nil || err != nil {
		return nil, shared.ErrNotFound
	}
	c, err := s.confirmations.GetConfirmation(ctx, shared.MustIDFromString(p.TenantID), shared.MustIDFromString(p.UserID), cid)
	if err != nil {
		return nil, err
	}
	if c.GrantID.String() != p.GrantID {
		return nil, shared.ErrNotFound
	}
	return &ConfirmationView{ID: c.ID.String(), Tool: c.Tool, Status: c.Status, Expired: !s.now().Before(c.ExpiresAt), ExpiresAt: c.ExpiresAt}, nil
}

// DecideConfirmation records the person's approval or refusal.
func (s *Service) DecideConfirmation(ctx context.Context, tenantID, userID, id shared.ID, approve bool, actor Actor) error {
	if s.confirmations == nil {
		return ErrConfirmationsUnavailable
	}
	c, err := s.confirmations.GetConfirmation(ctx, tenantID, userID, id)
	if err != nil {
		return err
	}
	if err := s.confirmations.DecideConfirmation(ctx, tenantID, userID, id, approve, s.now()); err != nil {
		return err
	}
	action, msg := auditdom.ActionMCPActionRefused, "MCP write action refused"
	if approve {
		action, msg = auditdom.ActionMCPActionConfirmed, "MCP write action confirmed"
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor, decisionEvent(action, c).WithMessage(msg))
	return nil
}

// Why the platform stopped a person's confirmation.
const (
	StoppedChanged    = "changed"
	StoppedRestricted = "campaign_restricted"
)

// ConfirmationStopped records that nothing was done, because of reason
// (StoppedChanged, StoppedRestricted), although the person confirmed.
func (s *Service) ConfirmationStopped(ctx context.Context, tenantID, userID, id shared.ID, reason string, actor Actor) {
	if s.confirmations == nil {
		return
	}
	c, err := s.confirmations.GetConfirmation(ctx, tenantID, userID, id)
	if err != nil {
		s.log.Warn("mcp oauth: read a stopped confirmation", "error", err.Error())
		return
	}
	ev := decisionEvent(auditdom.ActionMCPActionConfirmed, c).WithMetadata("reason", reason).
		WithMessage("MCP write action stopped: what the page showed is no longer true")
	if reason == StoppedRestricted {
		ev = ev.WithMessage("MCP write action stopped: the pentest campaign is closed to AI applications")
	}
	ev.Result = auditdom.ResultDenied
	s.logAudit(ctx, tenantID.String(), userID.String(), actor, ev)
}

// decisionEvent is the entry of a decision about c: which tool, and which
// application asked.
func decisionEvent(action auditdom.Action, c *mcpoauth.Confirmation) auditapp.AuditEvent {
	return auditapp.NewSuccessEvent(action, auditdom.ResourceTypeMCPGrant, c.ID.String()).
		WithResourceName(c.Tool).
		WithMetadata("tool", c.Tool).
		WithMetadata("client_name", safetext.SingleLine(c.ClientName, 200)).
		WithMetadata("grant_id", c.GrantID.String())
}
