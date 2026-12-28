package mcpoauth_test

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// An application that published its document in a private range the
// installation opened: what is connected keeps working and renewing, because
// only a new authorization reads the document. A new one is refused, and the
// refusal carries that the document could not be read.
func TestPrivateDocumentKeepsItsConnections(t *testing.T) {
	const private = "https://10.99.99.9/client.json"
	t.Cleanup(func() { _ = httpsec.SetConsolePrivateCIDRs(nil) })
	if err := httpsec.SetConsolePrivateCIDRs([]string{"10.99.99.0/24"}); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	ctx := context.Background()
	h.exec(`DELETE FROM mcp_oauth_clients WHERE client_id = $1`, private)
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM mcp_oauth_clients WHERE client_id = $1`, private)
	})
	h.cfg.Fetcher.(fakeFetcher)[private] = &mcpoauthdom.Client{ClientID: private, Kind: mcpoauthdom.ClientKindMetadataDocument,
		Name: "Inside Assistant", RedirectURIs: []string{redirect}}
	// Its publisher is approved, as it had to be for anyone to connect it.
	h.cfg.TrustedClientHosts = append([]string{"10.99.99.9"}, h.cfg.TrustedClientHosts...)
	h.svc = h.withTrustedHosts(h.cfg.TrustedClientHosts)
	user := h.member(h.tenant, "owner")
	q := authorizeQuery(map[string]string{"client_id": private})
	client := map[string]string{"client_id": private}
	tok, oerr := h.exchange(h.approve(user, h.tenant, q), verifier, client)
	if oerr != nil {
		t.Fatal(oerr)
	}

	// The upgrade: the server's own fetcher, and the stored copy is too old.
	h.cfg.Fetcher = mcpoauth.NewHTTPMetadataFetcher()
	svc, err := mcpoauth.NewService(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	h.exec(`UPDATE mcp_oauth_clients SET metadata_expires_at = now() - interval '1 day' WHERE client_id = $1`, private)

	for range 2 {
		if _, err := h.principal(tok.AccessToken); err != nil {
			t.Fatalf("the connection stopped working: %v", err)
		}
		if tok, oerr = h.refresh(tok.RefreshToken, client); oerr != nil {
			t.Fatalf("the connection does not renew: %v", oerr)
		}
	}

	_, aerr := h.svc.StartAuthorization(ctx, q)
	if aerr == nil || aerr.Code != "invalid_client" || aerr.Redirect || !aerr.DocumentUnread {
		t.Errorf("new authorization: %+v, want invalid_client saying the document was not read", aerr)
	}
	_, aerr = h.svc.StartAuthorization(ctx, authorizeQuery(map[string]string{"client_id": "octc_nobody"}))
	if aerr == nil || aerr.DocumentUnread {
		t.Errorf("an unknown registered application: %+v, want no word about a document", aerr)
	}
}
