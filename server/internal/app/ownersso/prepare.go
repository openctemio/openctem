package ownersso

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	maxClientID     = 500
	maxClientSecret = 1000
	googleClientID  = ".apps.googleusercontent.com"
	// personalAccounts is the Microsoft directory every personal account is
	// in: naming it would let anybody with such an account in.
	personalAccounts = "9188040d-6c67-4c5b-b112-36a304b66dad"
)

// DraftInput is the values of the organization's own application.
type DraftInput struct {
	// Provider is read when the draft is created only.
	Provider string
	ClientID string
	// ClientSecret may be empty on an edit that changes neither the client id
	// nor the directory: the stored one stays.
	ClientSecret    string
	DirectoryID     string
	SecretExpiresOn *time.Time
}

// ValidationError refuses a value of a setup. Message is written here and is
// shown to the person as it is.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func (e *ValidationError) Unwrap() error { return shared.ErrValidation }

func invalid(message string) error { return &ValidationError{Message: message} }

// DraftExists is a second setup for a provider; ID is the one there is.
type DraftExists struct{ ID shared.ID }

func (e *DraftExists) Error() string { return ssodraft.ErrExists.Error() }

func (e *DraftExists) Unwrap() error { return ssodraft.ErrExists }

// draftValues checks the values of a setup for provider and answers them as
// they are stored. An organization connects Microsoft or Google Workspace and
// types nothing that says where to send people.
func draftValues(provider identityprovider.Provider, in DraftInput) (DraftInput, error) {
	in.ClientID = strings.TrimSpace(in.ClientID)
	in.DirectoryID = strings.ToLower(strings.TrimSpace(in.DirectoryID))
	control := func(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) || !utf8.ValidString(s) }
	switch {
	case in.ClientID == "" || len(in.ClientID) > maxClientID || control(in.ClientID):
		return in, invalid("the client ID is missing or not valid")
	case len(in.ClientSecret) > maxClientSecret || control(in.ClientSecret):
		return in, invalid("the client secret is not valid")
	}
	switch provider {
	case identityprovider.ProviderEntraID:
		if !authapp.IsEntraDirectoryID(in.ClientID) {
			return in, invalid("the Application (client) ID is a GUID")
		}
		if !authapp.IsEntraDirectoryID(in.DirectoryID) || in.DirectoryID == personalAccounts {
			return in, invalid("the Directory (tenant) ID must be the GUID of your organization's directory")
		}
	case identityprovider.ProviderGoogleWorkspace:
		if !strings.HasSuffix(in.ClientID, googleClientID) {
			return in, invalid("the client ID of Google ends in " + googleClientID)
		}
		if in.DirectoryID != "" || in.SecretExpiresOn != nil {
			return in, invalid("Google Workspace takes a client ID and a client secret only")
		}
	default:
		return in, invalid("an organization can connect Microsoft Entra ID or Google Workspace")
	}
	return in, nil
}

// mayChange refuses a write while the platform does not let owners set
// sign-in up, or while it holds the connections locked.
func (s *Service) mayChange(ctx context.Context, tenantID shared.ID) error {
	if err := s.allowedByPlatform(ctx); err != nil {
		return err
	}
	lock, err := s.d.Locks.Get(ctx, tenantID)
	if err != nil {
		return err
	}
	if lock != nil {
		return ssolock.ErrLocked
	}
	return nil
}

// Prepare stores a new draft.
func (s *Service) Prepare(ctx context.Context, a Actor, in DraftInput, actx auditapp.AuditContext) (*Draft, error) {
	if err := s.mayChange(ctx, a.TenantID); err != nil {
		return nil, err
	}
	provider := identityprovider.Provider(in.Provider)
	in, err := draftValues(provider, in)
	if err != nil {
		return nil, err
	}
	if in.ClientSecret == "" {
		return nil, invalid("the client secret is missing")
	}
	sealed, err := s.d.Sealer.EncryptString(in.ClientSecret)
	if err != nil {
		return nil, fmt.Errorf("seal the client secret: %w", err)
	}
	d := &ssodraft.Draft{
		ID: shared.NewID(), TenantID: a.TenantID, Provider: provider, ClientID: in.ClientID,
		SecretEncrypted: sealed, DirectoryID: in.DirectoryID, SecretExpiresOn: in.SecretExpiresOn,
		PreparedBy: a.UserID,
	}
	if err := s.d.Drafts.Create(ctx, d); err != nil {
		if errors.Is(err, ssodraft.ErrExists) {
			other, gerr := s.d.Drafts.GetByProvider(ctx, a.TenantID, provider)
			if gerr != nil {
				return nil, err
			}
			return nil, &DraftExists{ID: other.ID}
		}
		return nil, err
	}
	changed := []string{"client_id", "client_secret"}
	if d.DirectoryID != "" {
		changed = append(changed, "directory_id")
	}
	if d.SecretExpiresOn != nil {
		changed = append(changed, "client_secret_expires_on")
	}
	s.saved(ctx, a, d, changed, actx)
	return s.draft(ctx, a.TenantID, d.ID)
}

// Edit saves the draft read at revision. Every save voids its test.
func (s *Service) Edit(ctx context.Context, a Actor, id shared.ID, revision int, in DraftInput, actx auditapp.AuditContext) (*Draft, error) {
	if err := s.mayChange(ctx, a.TenantID); err != nil {
		return nil, err
	}
	d, err := s.d.Drafts.Get(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	if d.Revision != revision {
		return nil, ssodraft.ErrChanged
	}
	if in, err = draftValues(d.Provider, in); err != nil {
		return nil, err
	}
	otherApplication := in.ClientID != d.ClientID || !strings.EqualFold(in.DirectoryID, d.DirectoryID)
	var changed []string
	if in.ClientID != d.ClientID {
		changed = append(changed, "client_id")
	}
	if !strings.EqualFold(in.DirectoryID, d.DirectoryID) {
		changed = append(changed, "directory_id")
	}
	if !sameDay(in.SecretExpiresOn, d.SecretExpiresOn) {
		changed = append(changed, "client_secret_expires_on")
	}
	switch {
	case in.ClientSecret != "":
		if d.SecretEncrypted, err = s.d.Sealer.EncryptString(in.ClientSecret); err != nil {
			return nil, fmt.Errorf("seal the client secret: %w", err)
		}
		changed = append(changed, "client_secret")
	case otherApplication:
		// The stored secret never goes to another application.
		return nil, invalid("type the client secret again when the client ID or the directory changes")
	}
	d.ClientID, d.DirectoryID, d.SecretExpiresOn, d.PreparedBy = in.ClientID, in.DirectoryID, in.SecretExpiresOn, a.UserID
	if err := s.d.Drafts.Save(ctx, d); err != nil {
		return nil, err
	}
	slices.Sort(changed)
	s.saved(ctx, a, d, changed, actx)
	return s.draft(ctx, a.TenantID, d.ID)
}

func sameDay(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.UTC().Format(time.DateOnly) == b.UTC().Format(time.DateOnly)
}

func (s *Service) saved(ctx context.Context, a Actor, d *ssodraft.Draft, changed []string, actx auditapp.AuditContext) {
	s.auditDraft(ctx, a, d, auditdom.ActionSSODraftSaved, "Sign-in setup saved", actx,
		map[string]any{"changed": changed})
}

// auditDraft records an act on a draft.
func (s *Service) auditDraft(ctx context.Context, a Actor, d *ssodraft.Draft, action auditdom.Action, message string,
	actx auditapp.AuditContext, more map[string]any) {
	actx.TenantID = a.TenantID.String()
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeIdentityProvider, d.ID.String()).
		WithSeverity(auditdom.SeverityMedium).
		WithMessage(message).
		WithMetadata("provider", string(d.Provider)).
		WithMetadata("draft_id", d.ID.String()).
		WithMetadata("revision", d.Revision)
	for k, v := range more {
		event = event.WithMetadata(k, v)
	}
	s.audit(context.WithoutCancel(ctx), actx, event)
}

// Discard removes the draft. It works while the platform does not let owners
// set sign-in up and while the sign-in is locked.
func (s *Service) Discard(ctx context.Context, a Actor, id shared.ID, revision int, actx auditapp.AuditContext) error {
	d, err := s.d.Drafts.Get(ctx, a.TenantID, id)
	if err != nil {
		return err
	}
	if err := s.d.Drafts.Delete(ctx, a.TenantID, id, revision); err != nil {
		return err
	}
	d.Revision = revision
	s.auditDraft(ctx, a, d, auditdom.ActionSSODraftDiscarded, "Sign-in setup discarded", actx, nil)
	return nil
}

// ErrNoPublicAddress: the public address of the app is not configured, so
// there is no address a provider could send people back to.
var ErrNoPublicAddress = errors.New("the public address of the app is not set")

// AppURL is the public address of the app.
func (s *Service) AppURL() string { return s.d.AppURL }

// StartTest starts a test sign-in of the draft at revision.
func (s *Service) StartTest(ctx context.Context, a Actor, id shared.ID, revision int, appURL string) (*authapp.SSOTestStart, error) {
	if err := s.mayChange(ctx, a.TenantID); err != nil {
		return nil, err
	}
	d, err := s.d.Drafts.Get(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	if d.Revision != revision {
		return nil, ssodraft.ErrChanged
	}
	if appURL == "" {
		return nil, ErrNoPublicAddress
	}
	return s.d.Tester.StartDraftTest(ctx, a.TenantID, a.UserID.String(), appURL, id, revision)
}

// TestResult answers the person who started a test of a draft of this
// organization. Another organization's test, a made-up id and a draft that is
// gone read the same.
func (s *Service) TestResult(ctx context.Context, a Actor, testID string) (*authapp.SSOTestResult, error) {
	res, draftID, err := s.d.Tester.DraftTestResult(ctx, a.TenantID, a.UserID.String(), testID)
	if err != nil {
		return nil, err
	}
	if _, err := s.d.Drafts.Get(ctx, a.TenantID, draftID); err != nil {
		if errors.Is(err, ssodraft.ErrNotFound) {
			return nil, authapp.ErrSSOTestNotFound
		}
		return nil, err
	}
	return res, nil
}

// draftOverview adds the drafts, the addresses to register at the provider
// and, for an owner, the proof turning a draft on would ask for.
func (s *Service) draftOverview(ctx context.Context, a Actor, out *Overview) error {
	drafts, err := s.d.Drafts.List(ctx, a.TenantID)
	if err != nil {
		return err
	}
	out.Drafts = make([]Draft, 0, len(drafts))
	for _, d := range drafts {
		view, err := s.draft(ctx, a.TenantID, d.ID)
		if errors.Is(err, ssodraft.ErrNotFound) {
			continue // discarded or turned on since it was listed
		}
		if err != nil {
			return err
		}
		out.Drafts = append(out.Drafts, *view)
	}
	if app := strings.TrimRight(s.d.AppURL, "/"); app != "" {
		callback := app + "/auth/sso/callback/"
		out.ReturnAddresses = ReturnAddresses{
			EntraID:         callback + string(identityprovider.ProviderEntraID),
			GoogleWorkspace: callback + string(identityprovider.ProviderGoogleWorkspace),
		}
	}
	if a.Owner {
		method, err := s.d.Proofs.StepUpMethodFor(ctx, a.UserID.String(), a.TenantID.String())
		if err != nil {
			return err
		}
		way, err := s.wayFor(ctx, a, method)
		if err != nil {
			return err
		}
		out.TurnOn = &TurnOn{TurnOnWay: way}
		if way.Way != WayCode {
			if out.TurnOn.AnotherOwnerCan, err = s.d.Proofs.AnotherOwnerHasCode(ctx, a.TenantID.String(), a.UserID.String()); err != nil {
				return err
			}
		}
	}
	return nil
}

// The states of a draft.
const (
	stateDraft   = "draft"
	stateTested  = "tested"
	stateWaiting = "waiting"
	testPassed   = "passed"
)

// draft is the view of one stored draft.
func (s *Service) draft(ctx context.Context, tenantID, id shared.ID) (*Draft, error) {
	f, err := s.d.TurnOns.Facts(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	d := f.Draft
	out := &Draft{
		ID: d.ID.String(), Provider: string(d.Provider), ClientID: d.ClientID, DirectoryID: d.DirectoryID,
		ClientSecretExpiresOn: d.SecretExpiresOn, Revision: d.Revision, State: stateDraft,
		PreparedBy: f.PreparedByName, PreparedAt: d.PreparedAt, SentBackAt: d.SentBackAt,
	}
	if f.Replaces != nil {
		replaces := f.Replaces.ID.String()
		out.ReplacesConnectionID = &replaces
	}
	if t := d.Test; t != nil {
		out.Test = &DraftTest{Status: testPassed, By: f.TestedByName, Account: safetext.Name(t.Account), At: t.At, ExpiresAt: t.ExpiresAt()}
		if t.WorkspaceDomain != "" {
			out.Test.WorkspaceDomain = &t.WorkspaceDomain
		}
	}
	if d.Tested(time.Now()) {
		// A test by anyone but an owner leaves the setup waiting for one.
		out.State = stateWaiting
		if f.TestedByRole == roleOwner {
			out.State = stateTested
		}
	}
	return out, nil
}
