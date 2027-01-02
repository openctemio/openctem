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
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// Changes that wait for a person (docs/specs/agent-press.md). A tool that
// changes something does nothing until the person the connection belongs to
// presses Confirm in the console, outside the AI application: a compromised
// or prompt-injected agent can answer an in-client prompt, but it cannot sign
// in as the person. The press carries out the stored arguments. A
// confirmation belongs to the person and their connection, waits
// ConfirmationTTL for the press and runs once.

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

// SummaryMessage is a confirmation summary as a stable code and typed
// values (see mcpoauth.Confirmation.SummaryCode).
type SummaryMessage struct {
	Code   string
	Params map[string]any
	// Pairs: the values are a list of pairs of records, every one shown, and
	// hold no text of an application. They may take maxPairsParamsBytes.
	Pairs bool
}

// maxSummaryParamsBytes bounds the stored values. The longest text a write
// tool takes (4000 characters) fits in every script.
const maxSummaryParamsBytes = 28 * 1024

// maxPairsParamsBytes is the same for a list of pairs: the two names and places
// of 50 pairs fit in every script. The table allows 128 KiB.
const maxPairsParamsBytes = 124 * 1024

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
	most := maxSummaryParamsBytes
	if m.Pairs {
		most = maxPairsParamsBytes
	}
	if b.Len() > most {
		return ErrSummaryTooLong
	}
	return nil
}

// ErrSummaryTooLong refuses an action the confirmation page could not show
// whole. Nothing is ever cut: the person would approve what they cannot read.
var ErrSummaryTooLong = fmt.Errorf("%w: the text is too long to be shown whole to the person who confirms it; send a shorter one", shared.ErrValidation)

// Proposal is a change that was worked out and not made.
type Proposal struct {
	Tool string
	// Args are the canonical arguments the tool runs with, ArgsDigest is
	// ArgsDigest of them.
	Args       json.RawMessage
	ArgsDigest string
	// Items are the records with their values before and after, a JSON array;
	// empty for a tool that names none.
	Items json.RawMessage
	// Summary and Message are what the person is shown. Without a message
	// the page offers no Confirm.
	Summary string
	Message *SummaryMessage
}

// maxProposalArgs and maxProposalItems are what the table takes.
const (
	maxProposalArgs  = 128 * 1024
	maxProposalItems = 1024 * 1024 * 3 / 4 // the stored form has more spaces
)

// Digest is the version of what the person is shown and of the records
// behind it. The same change always has the same digest.
func (a *Proposal) Digest() string {
	v := map[string]any{"summary": safetext.Clean(a.Summary), "items": string(a.Items)}
	if a.Message != nil {
		v["code"], v["params"] = a.Message.Code, a.Message.Params
	}
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Origin is who proposes: a connection of the person.
type Origin struct {
	TenantID, UserID, GrantID shared.ID
	// ClientName and ClientID name its application.
	ClientName, ClientID string
}

// OriginOf is the origin of a connection's principal.
func OriginOf(p *Principal) Origin {
	return Origin{TenantID: shared.MustIDFromString(p.TenantID), UserID: shared.MustIDFromString(p.UserID),
		GrantID: shared.MustIDFromString(p.GrantID), ClientName: p.ClientName, ClientID: p.ClientID}
}

// confirmation is the row of a proposal. One whose text or values cannot be
// shown whole is refused with shared.ErrValidation.
func (s *Service) confirmation(o Origin, a Proposal, status mcpoauth.ConfirmationStatus) (*mcpoauth.Confirmation, error) {
	if o.UserID.IsZero() || o.GrantID.IsZero() {
		return nil, mcpoauth.ErrConfirmationRequired
	}
	if len(a.Args) > maxProposalArgs || len(a.Items) > maxProposalItems {
		return nil, ErrSummaryTooLong
	}
	now := s.now()
	c := &mcpoauth.Confirmation{
		ID: shared.NewID(), TenantID: o.TenantID, UserID: o.UserID, GrantID: o.GrantID,
		Tool: a.Tool, Args: a.Args, ArgsDigest: a.ArgsDigest, Status: status, CreatedAt: now, ExpiresAt: now.Add(mcpoauth.ConfirmationTTL),
	}
	return c, setShown(c, a)
}

// setShown puts what the person is shown of a into c.
func setShown(c *mcpoauth.Confirmation, a Proposal) error {
	// What the person approves must be what is stored: no bidi, zero-width or
	// tag characters can make the page read differently from the text.
	a.Summary = safetext.Clean(a.Summary)
	if utf8.RuneCountInString(a.Summary) > maxSummaryChars {
		return ErrSummaryTooLong
	}
	c.Summary, c.Items, c.ViewDigest, c.SummaryCode, c.SummaryParams = a.Summary, a.Items, a.Digest(), "", nil
	if a.Message != nil {
		if err := a.Message.check(); err != nil {
			return err
		}
		c.SummaryCode, c.SummaryParams = a.Message.Code, a.Message.Params
	}
	return nil
}

// RequestConfirmation records a change that waits for its person and returns
// where they decide. Asked again while the person has not answered, it returns
// the same confirmation. A *mcpoauth.ConfirmationLimitError: too many wait, or
// were not approved. There is nobody to ask for an API key.
func (s *Service) RequestConfirmation(ctx context.Context, o Origin, a Proposal, actor Actor) (*PendingConfirmation, error) {
	if s.confirmations == nil {
		return nil, ErrConfirmationsUnavailable
	}
	c, err := s.confirmation(o, a, mcpoauth.ConfirmationPending)
	if err != nil {
		return nil, err
	}
	now := c.CreatedAt
	created, err := s.confirmations.CreateConfirmation(ctx, c)
	if le := (*mcpoauth.ConfirmationLimitError)(nil); errors.As(err, &le) {
		for i := range le.Waiting {
			le.Waiting[i].URL = s.ConfirmationPage(o.TenantID.String(), le.Waiting[i].ID.String())
		}
	}
	if err != nil {
		return nil, err
	}
	pending := &PendingConfirmation{ID: c.ID.String(), URL: s.ConfirmationPage(o.TenantID.String(), c.ID.String()), EndsIn: c.ExpiresAt.Sub(now)}
	if !created {
		return pending, nil
	}
	c.ClientName = o.ClientName
	s.logAudit(ctx, o.TenantID.String(), o.UserID.String(), actor, decisionEvent(auditdom.ActionMCPActionRequested, c).
		WithMessage(o.ClientName+" asked to run "+a.Tool+"; waiting for confirmation").WithMetadata("client_id", o.ClientID))
	return pending, nil
}

// RecordChange records a change that runs at once, before it runs. Its
// result is stored with SaveConfirmationResult.
func (s *Service) RecordChange(ctx context.Context, o Origin, a Proposal) (shared.ID, error) {
	if s.confirmations == nil {
		return shared.ID{}, ErrConfirmationsUnavailable
	}
	c, err := s.confirmation(o, a, mcpoauth.ConfirmationUsed)
	if err != nil {
		return shared.ID{}, err
	}
	_, err = s.confirmations.CreateConfirmation(ctx, c)
	return c.ID, err
}

// ConfirmationView is a confirmation as its person and application see it.
type ConfirmationView struct {
	mcpoauth.Confirmation
	Expired bool
}

// Waits reports whether the person can still answer.
func (v *ConfirmationView) Waits() bool {
	return v.Status == mcpoauth.ConfirmationPending && !v.Expired
}

// view is c as the page and the application see it.
func (s *Service) view(c *mcpoauth.Confirmation) *ConfirmationView {
	v := &ConfirmationView{Confirmation: *c, Expired: !s.now().Before(c.ExpiresAt)}
	// Cleaned again on the way out: the client name (a registered metadata
	// document) is shown to the person too.
	v.Summary, v.ClientName = safetext.Clean(c.Summary), safetext.SingleLine(c.ClientName, 200)
	return v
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
	return s.view(c), nil
}

// ConfirmationStatus is GetConfirmation for the application that asked for
// it: another connection's confirmation, also of the same person, is not
// found.
func (s *Service) ConfirmationStatus(ctx context.Context, p *Principal, id string) (*ConfirmationView, error) {
	cid, err := shared.IDFromString(id)
	if p == nil || err != nil {
		return nil, shared.ErrNotFound
	}
	v, err := s.GetConfirmation(ctx, shared.MustIDFromString(p.TenantID), shared.MustIDFromString(p.UserID), cid)
	if err != nil {
		return nil, err
	}
	if v.GrantID.String() != p.GrantID {
		return nil, shared.ErrNotFound
	}
	return v, nil
}

// ConfirmationPage is where the person answers a confirmation. The link names
// the organization, so that the page opens in it whichever one the person's
// browser is in.
func (s *Service) ConfirmationPage(tenantID, id string) string {
	return weblink.WithOrg(s.endpoints.Issuer+ConfirmPagePath+id, tenantID)
}

// ReplaceConfirmation stores what the change of v is now, in place of the
// version the person saw, and returns the new version. The time to answer
// does not start again.
func (s *Service) ReplaceConfirmation(ctx context.Context, v *ConfirmationView, a Proposal) (*ConfirmationView, error) {
	c, seen := v.Confirmation, v.ViewDigest
	if err := setShown(&c, a); err != nil {
		return nil, err
	}
	if err := s.confirmations.ReplaceConfirmationView(ctx, &c, seen, s.now()); err != nil {
		return nil, err
	}
	return s.view(&c), nil
}

// ClaimConfirmation makes the caller the one who carries v out, in the
// version they saw. mcpoauth.ErrNotFound: it was answered, has expired or was
// replaced. chosen are the records the person ticked, kept in the history
// line: they are known even when the server stops while the change runs.
func (s *Service) ClaimConfirmation(ctx context.Context, v *ConfirmationView, actor Actor, chosen ...string) error {
	if err := s.confirmations.ClaimConfirmation(ctx, v.TenantID, v.UserID, v.ID, v.ViewDigest, s.now()); err != nil {
		return err
	}
	event := decisionEvent(auditdom.ActionMCPActionConfirmed, &v.Confirmation).WithMessage("MCP write action confirmed")
	if len(chosen) > 0 {
		event = event.WithMetadata("records", chosen)
	}
	s.logAudit(ctx, v.TenantID.String(), v.UserID.String(), actor, event)
	return nil
}

// SaveConfirmationResult stores what became of a change, a JSON object.
func (s *Service) SaveConfirmationResult(ctx context.Context, tenantID, id shared.ID, result json.RawMessage) error {
	return s.confirmations.SaveConfirmationResult(ctx, tenantID, id, result)
}

// DenyConfirmation records the person's refusal.
func (s *Service) DenyConfirmation(ctx context.Context, tenantID, userID, id shared.ID, actor Actor) error {
	if s.confirmations == nil {
		return ErrConfirmationsUnavailable
	}
	c, err := s.confirmations.GetConfirmation(ctx, tenantID, userID, id)
	if err != nil {
		return err
	}
	if err := s.confirmations.DenyConfirmation(ctx, tenantID, userID, id, s.now()); err != nil {
		return err
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor, decisionEvent(auditdom.ActionMCPActionRefused, c).WithMessage("MCP write action refused"))
	return nil
}

// Why the platform stopped a person's confirmation.
const (
	StoppedChanged    = "changed"
	StoppedRestricted = "campaign_restricted"
	// StoppedEnded: the connection ended, or may not do it any more.
	StoppedEnded = "not_allowed_now"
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
	if reason == StoppedEnded {
		ev = ev.WithMessage("MCP write action stopped: the connection has ended or may not do this any more")
	}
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
