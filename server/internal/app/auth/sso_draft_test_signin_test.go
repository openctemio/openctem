package auth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// Tests of a test sign-in bound to a stored draft
// (docs/specs/organization-sign-in-own-provider.md).

// memDrafts keeps drafts with the revision rule of the repository.
type memDrafts struct {
	rows     map[shared.ID]*ssodraft.Draft
	outcomes []ssodraft.TestOutcome
}

func (m *memDrafts) Get(_ context.Context, tenantID, id shared.ID) (*ssodraft.Draft, error) {
	d, ok := m.rows[id]
	if !ok || d.TenantID != tenantID {
		return nil, ssodraft.ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *memDrafts) FinishedTest(_ context.Context, tenantID, id shared.ID, revision int, o ssodraft.TestOutcome) error {
	m.outcomes = append(m.outcomes, o)
	d, ok := m.rows[id]
	if !ok || d.TenantID != tenantID || d.Revision != revision {
		return nil
	}
	switch {
	case o.Passed:
		d.Test = &ssodraft.Test{By: o.By, Account: o.Account, WorkspaceDomain: o.WorkspaceDomain, At: o.At}
	case o.ClearsPass:
		d.Test = nil
	}
	return nil
}

// preparer signs the tests of this file; a draft records user ids.
var preparer = shared.NewID()

func (f *ssoTestFixture) prepareEntra(t *testing.T) (*memDrafts, *ssodraft.Draft) {
	t.Helper()
	secret, err := f.svc.encryptor.EncryptString("draft-secret")
	if err != nil {
		t.Fatal(err)
	}
	d := &ssodraft.Draft{ID: shared.NewID(), TenantID: f.tenant.ID(), Provider: identityproviderdom.ProviderEntraID,
		ClientID: entraClientID, SecretEncrypted: secret, DirectoryID: entraOrgDir, Revision: 3}
	m := &memDrafts{rows: map[shared.ID]*ssodraft.Draft{d.ID: d}}
	f.svc.SetDraftTests(m)
	return m, d
}

func (f *ssoTestFixture) openDraft(t *testing.T, d *ssodraft.Draft) (testID, state, binding string) {
	t.Helper()
	ctx := context.Background()
	start, err := f.svc.StartDraftTest(ctx, f.tenant.ID(), preparer.String(), ssoTestAppURL, d.ID, d.Revision)
	if err != nil {
		t.Fatalf("StartDraftTest: %v", err)
	}
	res, err := f.svc.BeginProviderTest(ctx, string(d.Provider), start.Token)
	if err != nil {
		t.Fatalf("BeginProviderTest: %v", err)
	}
	u, err := url.Parse(res.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	f.idp.nonce = u.Query().Get("nonce")
	return start.TestID, u.Query().Get("state"), res.BrowserBinding
}

func (f *ssoTestFixture) finishDraft(t *testing.T, testID, state, binding string) *SSOTestResult {
	t.Helper()
	if err := f.svc.CompleteProviderTest(context.Background(), SSOTestCallback{
		Provider: entraID, State: state, Code: "the-code", BrowserBinding: binding,
	}); err != nil {
		t.Fatalf("CompleteProviderTest: %v", err)
	}
	res, err := f.svc.ProviderTestResult(context.Background(), f.tenant.ID(), preparer.String(), testID)
	if err != nil {
		t.Fatalf("ProviderTestResult: %v", err)
	}
	return res
}

func TestDraftTest_PassMarksTheTestedRevision(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	m, d := f.prepareEntra(t)
	id, state, binding := f.openDraft(t, d)
	got := f.finishDraft(t, id, state, binding)
	if got.Status != SSOTestPassed {
		t.Fatalf("result %+v", got)
	}
	test := m.rows[d.ID].Test
	if test == nil || test.By != preparer || test.Account != "alice@contoso.com" || test.WorkspaceDomain != "" || test.At.IsZero() {
		t.Fatalf("recorded %+v", test)
	}
	f.requireNothingWritten(t)
}

func TestDraftTest_LateResultDoesNotCount(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	m, d := f.prepareEntra(t)
	id, state, binding := f.openDraft(t, d)
	m.rows[d.ID].Revision++
	if got := f.finishDraft(t, id, state, binding); got.Status != SSOTestPassed {
		t.Fatalf("the result is still shown: %+v", got)
	}
	if m.rows[d.ID].Test != nil {
		t.Fatal("a draft edited while the test ran is marked tested")
	}
}

func TestDraftTest_OnlyTheNamedRevision(t *testing.T) {
	ctx := context.Background()
	f := newSSOTestFixture(t, goodEntraToken())
	_, d := f.prepareEntra(t)
	_, err := f.svc.StartDraftTest(ctx, f.tenant.ID(), preparer.String(), ssoTestAppURL, d.ID, d.Revision-1)
	if !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("an old revision: %v", err)
	}
	_, err = f.svc.StartDraftTest(ctx, shared.NewID(), preparer.String(), ssoTestAppURL, d.ID, d.Revision)
	if !errors.Is(err, ssodraft.ErrNotFound) && !errors.Is(err, ErrSSOTestNotFound) {
		t.Fatalf("another organization: %v", err)
	}
}

// A failure that speaks about the setup clears an earlier pass; canceling or
// another browser does not.
func TestDraftTest_WhichFailuresClearAPass(t *testing.T) {
	cases := map[string]struct {
		break_ func(*ssoTestFixture)
		send   func(in *SSOTestCallback)
		reason string
		clears bool
	}{
		"client refused": {break_: func(f *ssoTestFixture) { f.sent.next = tokenRefusal("invalid_client") }, reason: SSOTestReasonClientRefused, clears: true},
		"code refused":   {break_: func(f *ssoTestFixture) { f.sent.next = tokenRefusal("invalid_grant") }, reason: SSOTestReasonExchangeFailed, clears: true},
		"unverified":     {break_: func(f *ssoTestFixture) { f.idp.tok.edov = false }, reason: SSOTestReasonEmailUnverified, clears: true},
		"other directory": {break_: func(f *ssoTestFixture) { f.idp.tok.tid = entraOtherDir },
			reason: SSOTestReasonInvalidToken, clears: true},
		"canceled": {send: func(in *SSOTestCallback) { in.Code, in.Error = "", "access_denied" },
			reason: SSOTestReasonProviderRefused},
		"another browser": {send: func(in *SSOTestCallback) { in.BrowserBinding = "someone else" }, reason: SSOTestReasonOtherBrowser},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSSOTestFixture(t, goodEntraToken())
			m, d := f.prepareEntra(t)
			m.rows[d.ID].Test = &ssodraft.Test{Account: "earlier@contoso.com"}
			_, state, binding := f.openDraft(t, d)
			if c.break_ != nil {
				c.break_(f)
			}
			in := SSOTestCallback{Provider: entraID, State: state, Code: "the-code", BrowserBinding: binding}
			if c.send != nil {
				c.send(&in)
			}
			if err := f.svc.CompleteProviderTest(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			if len(m.outcomes) != 1 || m.outcomes[0].Passed || m.outcomes[0].Reason != c.reason || m.outcomes[0].ClearsPass != c.clears {
				t.Fatalf("outcome %+v", m.outcomes)
			}
			if cleared := m.rows[d.ID].Test == nil; cleared != c.clears {
				t.Fatalf("cleared = %v, want %v", cleared, c.clears)
			}
		})
	}
}

// The workspace of a Google draft is what the provider says, never typed; a
// personal account has none and fails.
func TestDraftTest_GoogleNeedsWorkspace(t *testing.T) {
	for name, c := range map[string]struct{ hd, status, reason, stored string }{
		"a workspace nobody proved": {hd: "Other.Example.ORG", status: SSOTestPassed, stored: "other.example.org"},
		"a personal account":        {hd: "", status: SSOTestFailed, reason: SSOTestReasonDomainNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newSSOTestFixture(t, goodEntraToken())
			google := mockGoogle(t, "bob@other.example.org", c.hd)
			target, err := url.Parse(google.srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: tlsRedirectTransport{target: target, base: google.srv.Client().Transport}}
			f.svc.httpClient = client
			f.svc.oidcVerifier = newOIDCVerifier(client, f.svc.logger)
			secret, err := f.svc.encryptor.EncryptString("draft-secret")
			if err != nil {
				t.Fatal(err)
			}
			d := &ssodraft.Draft{ID: shared.NewID(), TenantID: f.tenant.ID(), Provider: identityproviderdom.ProviderGoogleWorkspace,
				ClientID: "client-id", SecretEncrypted: secret, Revision: 1}
			m := &memDrafts{rows: map[shared.ID]*ssodraft.Draft{d.ID: d}}
			f.svc.SetDraftTests(m)

			start, err := f.svc.StartDraftTest(ctx, f.tenant.ID(), preparer.String(), ssoTestAppURL, d.ID, d.Revision)
			if err != nil {
				t.Fatalf("StartDraftTest: %v", err)
			}
			res, err := f.svc.BeginProviderTest(ctx, string(d.Provider), start.Token)
			if err != nil {
				t.Fatalf("BeginProviderTest: %v", err)
			}
			u, err := url.Parse(res.AuthorizationURL)
			if err != nil {
				t.Fatal(err)
			}
			google.nonce = u.Query().Get("nonce")
			if err := f.svc.CompleteProviderTest(ctx, SSOTestCallback{Provider: string(d.Provider),
				State: u.Query().Get("state"), Code: "the-code", BrowserBinding: res.BrowserBinding}); err != nil {
				t.Fatal(err)
			}
			if _, draft, err := f.svc.DraftTestResult(ctx, f.tenant.ID(), preparer.String(), start.TestID); err != nil || draft != d.ID {
				t.Fatalf("the draft of the test: %s %v", draft, err)
			}
			if _, _, err := f.svc.DraftTestResult(ctx, shared.NewID(), preparer.String(), start.TestID); !errors.Is(err, ErrSSOTestNotFound) {
				t.Fatalf("another organization reads the test: %v", err)
			}
			got, err := f.svc.ProviderTestResult(ctx, f.tenant.ID(), preparer.String(), start.TestID)
			if err != nil || got.Status != c.status || got.Reason != c.reason {
				t.Fatalf("result %+v %v", got, err)
			}
			test := m.rows[d.ID].Test
			if (test != nil) != (c.status == SSOTestPassed) || (test != nil && test.WorkspaceDomain != c.stored) {
				t.Fatalf("recorded %+v", test)
			}
		})
	}
}

// A directory typed wrong: the sign-in comes from another directory, the test
// fails and the draft is not marked tested.
func TestDraftTest_WrongDirectory(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	m, d := f.prepareEntra(t)
	id, state, binding := f.openDraft(t, d)
	f.idp.tok.tid = entraOtherDir
	got := f.finishDraft(t, id, state, binding)
	if got.Status != SSOTestFailed || got.Reason != SSOTestReasonInvalidToken || m.rows[d.ID].Test != nil {
		t.Fatalf("result %+v, recorded %+v", got, m.rows[d.ID].Test)
	}
}
