package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// directoryService answers Microsoft's discovery document per domain and
// records every address asked for.
func directoryService(t *testing.T, docs map[string]string) (*SSOService, *[]string) {
	t.Helper()
	var asked []string
	client := &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		domain := strings.Split(r.URL.Path, "/")[1]
		if domain == "down.example.com" {
			return nil, errors.New("connection refused")
		}
		doc, ok := docs[domain]
		status := http.StatusOK
		if !ok {
			doc, status = `{"error":"invalid_tenant"}`, http.StatusBadRequest
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(doc))}, nil
	})}
	return &SSOService{oidcVerifier: newOIDCVerifier(client, logger.NewNop()), encryptor: crypto.NewNoOpEncryptor(), logger: logger.NewNop()}, &asked
}

func issuerDoc(dir string) string {
	return `{"issuer":"https://login.microsoftonline.com/` + dir + `/v2.0"}`
}

// Scenario 10: a domain is shown as its directory's GUID.
func TestEntraDirectory_DomainFound(t *testing.T) {
	svc, asked := directoryService(t, map[string]string{"example.com": issuerDoc(strings.ToUpper(entraOrgDir))})
	got, err := svc.LookupEntraDirectory(context.Background(), " Example.COM ")
	if err != nil {
		t.Fatal(err)
	}
	if got.Domain != "example.com" || got.DirectoryID != entraOrgDir {
		t.Fatalf("got %+v", got)
	}
	want := "https://login.microsoftonline.com/example.com/v2.0/.well-known/openid-configuration"
	if len(*asked) != 1 || (*asked)[0] != want {
		t.Fatalf("asked %v, want only %s", *asked, want)
	}
}

// Scenario 11: text that is not a domain leaves no request.
func TestEntraDirectory_NotADomain(t *testing.T) {
	svc, asked := directoryService(t, nil)
	for _, in := range []string{
		"", "common", "organizations", "consumers", "localhost", entraOrgDir, "https://example.com", "example.com/x",
		"example.com:443", "a@example.com", "example.com?x", "example.com#x", "..", "example..com", "-a.example.com",
		"exa mple.com", "example.com%2f..%2fcommon", "10.0.0.1", "[::1]", strings.Repeat("a.", 130) + "com",
	} {
		if _, err := svc.LookupEntraDirectory(context.Background(), in); !errors.Is(err, ErrDirectoryDomainInvalid) {
			t.Errorf("%q: %v, want not a domain", in, err)
		}
	}
	if len(*asked) != 0 {
		t.Fatalf("requests left: %v", *asked)
	}
}

// Scenario 11: a domain without one directory, a strange answer, no answer.
func TestEntraDirectory_NoSingleDirectory(t *testing.T) {
	svc, _ := directoryService(t, map[string]string{
		"template.example.com": `{"issuer":"https://login.microsoftonline.com/{tenantid}/v2.0"}`,
		"other.example.com":    `{"issuer":"https://evil.example.org/` + entraOrgDir + `/v2.0"}`,
		"suffix.example.com":   `{"issuer":"https://login.microsoftonline.com/` + entraOrgDir + `/v2.0/x"}`,
	})
	for _, d := range []string{"unknown.example.com", "template.example.com", "other.example.com", "suffix.example.com"} {
		if _, err := svc.LookupEntraDirectory(context.Background(), d); !errors.Is(err, ErrDirectoryNotFound) {
			t.Errorf("%s: %v, want not found", d, err)
		}
	}
	if _, err := svc.LookupEntraDirectory(context.Background(), "down.example.com"); !errors.Is(err, ErrDirectoryUnreachable) {
		t.Errorf("no answer: %v", err)
	}
}

// The pair an owner approves is a true one.
func TestEntraDirectory_DomainMustMatchTheDirectory(t *testing.T) {
	svc, asked := directoryService(t, map[string]string{"example.com": issuerDoc(entraOrgDir)})
	ctx := context.Background()
	if d, err := svc.CheckDirectoryDomain(ctx, entraID, entraOrgDir, "Example.com"); err != nil || d != "example.com" {
		t.Fatalf("matching pair: %q, %v", d, err)
	}
	if _, err := svc.CheckDirectoryDomain(ctx, entraID, entraOtherDir, "example.com"); !errors.Is(err, ErrDirectoryDomainMismatch) {
		t.Fatalf("another directory's id: %v", err)
	}
	before := len(*asked)
	if d, err := svc.CheckDirectoryDomain(ctx, entraID, entraOrgDir, ""); err != nil || d != "" {
		t.Fatalf("no domain: %q, %v", d, err)
	}
	if _, err := svc.CheckDirectoryDomain(ctx, "okta", "https://example.okta.com", "example.com"); !errors.Is(err, identityproviderdom.ErrInvalidConfig) {
		t.Fatalf("another provider: %v", err)
	}
	if len(*asked) != before {
		t.Fatal("a request left without need")
	}
}

// The domain is kept with the directory it was found for, and goes when the
// directory is changed without one.
func TestEntraDirectory_KeptWithItsDirectory(t *testing.T) {
	svc, _ := directoryService(t, nil)
	tenantID := shared.NewID().String()
	ip, err := svc.BuildProvider(CreateProviderInput{
		TenantID: tenantID, Provider: entraID, DisplayName: "Entra", ClientID: "c", ClientSecret: "s",
		TenantIdentifier: entraOrgDir, DirectoryDomain: "example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if DirectoryDomain(ip) != "example.com" || ip.TenantIdentifier() != entraOrgDir {
		t.Fatalf("stored %q for %q", DirectoryDomain(ip), ip.TenantIdentifier())
	}
	svc.ipRepo = &fakeProviderByID{ip: ip}
	ptr := func(s string) *string { return &s }
	update := func(in UpdateProviderInput) *identityproviderdom.IdentityProvider {
		t.Helper()
		in.ID, in.TenantID = ip.ID(), tenantID
		got, uerr := svc.BuildProviderUpdate(context.Background(), in)
		if uerr != nil {
			t.Fatal(uerr)
		}
		return got
	}
	if got := update(UpdateProviderInput{DisplayName: ptr("New name"), TenantIdentifier: ptr(entraOrgDir)}); DirectoryDomain(got) != "example.com" {
		t.Fatal("an unrelated change dropped the domain")
	}
	if got := update(UpdateProviderInput{TenantIdentifier: ptr(entraOtherDir), ClientSecret: ptr("s2")}); DirectoryDomain(got) != "" {
		t.Fatal("the domain of the old directory stayed with the new one")
	}
	if got := update(UpdateProviderInput{TenantIdentifier: ptr(entraOrgDir), ClientSecret: ptr("s3"), DirectoryDomain: ptr("example.com")}); DirectoryDomain(got) != "example.com" {
		t.Fatal("the new domain was not kept")
	}
}

type fakeProviderByID struct {
	identityproviderdom.Repository
	ip *identityproviderdom.IdentityProvider
}

func (f *fakeProviderByID) GetByID(context.Context, string, string) (*identityproviderdom.IdentityProvider, error) {
	return f.ip, nil
}
