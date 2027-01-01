package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// DraftTests reads the draft under test and records how its test ended.
type DraftTests interface {
	Get(ctx context.Context, tenantID, id shared.ID) (*ssodraft.Draft, error)
	// FinishedTest records the outcome against revision; nothing is written
	// when the draft moved on.
	FinishedTest(ctx context.Context, tenantID, id shared.ID, revision int, o ssodraft.TestOutcome) error
}

// SetDraftTests wires the drafts an organization tests.
func (s *SSOService) SetDraftTests(d DraftTests) { s.drafts = d }

// StartDraftTest starts a test sign-in with the values of a stored draft, at
// the revision the caller was shown.
func (s *SSOService) StartDraftTest(ctx context.Context, tenantID shared.ID, requesterID, appURL string, draftID shared.ID, revision int) (*SSOTestStart, error) {
	if _, err := shared.IDFromString(requesterID); err != nil {
		return nil, ErrSSOTestNotFound
	}
	if s.drafts == nil {
		return nil, errors.New("sign-in drafts are not wired")
	}
	if _, err := s.tenantRepo.GetByID(ctx, tenantID); err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil, ErrSSOTestNotFound
		}
		return nil, fmt.Errorf("get organization: %w", err)
	}
	d, err := s.drafts.Get(ctx, tenantID, draftID)
	if err != nil {
		return nil, err
	}
	if d.Revision != revision {
		return nil, ssodraft.ErrChanged
	}
	app := strings.TrimRight(appURL, "/")
	redirectURI := app + "/auth/sso/callback/" + string(d.Provider)
	if err := s.validateRedirectURI(redirectURI); err != nil {
		return nil, err
	}
	// The scopes turning the draft on will leave the connection with.
	scopes := identityproviderdom.DefaultScopes(d.Provider)
	saved, err := s.ipRepo.GetByTenantAndProvider(ctx, tenantID.String(), d.Provider)
	switch {
	case err == nil:
		scopes = saved.Scopes()
	case !errors.Is(err, identityproviderdom.ErrNotFound):
		return nil, fmt.Errorf("get provider: %w", err)
	}
	return s.openProviderTest(ctx, app, ssoTestRecord{
		TenantID: tenantID.String(), RequesterID: requesterID, Provider: string(d.Provider),
		ClientID: d.ClientID, SecretEncrypted: d.SecretEncrypted, Directory: d.DirectoryID,
		Scopes:      withOpenIDScope(identityproviderdom.RequestScopes(d.Provider, scopes)),
		RedirectURI: redirectURI, DraftID: d.ID.String(), DraftRevision: d.Revision,
	})
}

// recordDraftTest writes how the test of a draft ended. A result that cannot be
// stored is not shown as a pass: turning on reads the draft, not the screen.
func (s *SSOService) recordDraftTest(ctx context.Context, rec ssoTestRecord, res SSOTestResult, workspace string) SSOTestResult {
	broken := SSOTestResult{Status: SSOTestFailed, Reason: SSOTestReasonInternal, CheckedAt: res.CheckedAt}
	tenantID, terr := shared.IDFromString(rec.TenantID)
	draftID, derr := shared.IDFromString(rec.DraftID)
	by, berr := shared.IDFromString(rec.RequesterID)
	if s.drafts == nil || terr != nil || derr != nil || berr != nil {
		return broken
	}
	o := ssodraft.TestOutcome{By: by, Passed: res.Status == SSOTestPassed, Reason: res.Reason}
	if res.CheckedAt != nil {
		o.At = *res.CheckedAt
	}
	switch res.Reason {
	case SSOTestReasonClientRefused, SSOTestReasonExchangeFailed, SSOTestReasonEmailUnverified, SSOTestReasonInvalidToken:
		o.ClearsPass = true
	}
	if o.Passed {
		o.Account, o.WorkspaceDomain = res.Email, workspace
	}
	if err := s.drafts.FinishedTest(ctx, tenantID, draftID, rec.DraftRevision, o); err != nil {
		s.logger.Error("could not record the test of a sign-in draft", "tenant_id", rec.TenantID, "error", err)
		return broken
	}
	return res
}
