package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/findingimport"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// An import-only key's format limit: no format gets the key's, the same
// format (or the limited mapping at any version) passes, another is 403.
func TestApplyImportFormatLimit(t *testing.T) {
	cases := []struct {
		limit, sent, want string
		refused           bool
	}{
		{"", "nessus", "nessus", false},
		{"ctis", "", "ctis", false},
		{"ctis", "ctis", "ctis", false},
		{"ctis", "sarif", "sarif", true},
		{"mapping:scanner-x", "mapping:scanner-x@3", "mapping:scanner-x@3", false},
		{"mapping:scanner-x", "mapping:scanner-x", "mapping:scanner-x", false},
		{"mapping:scanner-x", "mapping:scanner-xy@1", "", true},
		{"mapping:scanner-x", "ctis", "", true},
	}
	for _, c := range cases {
		q := url.Values{}
		if c.sent != "" {
			q.Set("format", c.sent)
		}
		err := applyImportFormatLimit(q, c.limit)
		if (err != nil) != c.refused {
			t.Errorf("limit %q sent %q: refused=%v, want %v", c.limit, c.sent, err != nil, c.refused)
			continue
		}
		if !c.refused && q.Get("format") != c.want {
			t.Errorf("limit %q sent %q: format %q, want %q", c.limit, c.sent, q.Get("format"), c.want)
		}
	}
}

func TestValidImportFormat(t *testing.T) {
	for f, want := range map[string]bool{
		"": true, "ctis": true, "sarif": true, "mapping:scanner-x": true,
		"nope-format": false, "../x": false, "mapping:": false, "CTIS": false,
	} {
		if got := validImportFormat(f); got != want {
			t.Errorf("validImportFormat(%q) = %v, want %v", f, got, want)
		}
	}
}

type importKeyAuth struct{ key *apikeydom.APIKey }

func (a importKeyAuth) AuthenticateWithPermissions(context.Context, string, string) (*apikeydom.APIKey, []string, error) {
	return a.key, a.key.Scopes(), nil
}

// doKeyImport sends an upload through the real API-key authenticator.
func doKeyImport(t *testing.T, h *FindingImportHandler, key *apikeydom.APIKey, query string, body io.Reader, ctype string) *httptest.ResponseRecorder {
	t.Helper()
	jwt := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("JWT path for a key request") })
	}
	chain := middleware.NewAPIKeyAuth(importKeyAuth{key}, logger.NewNop()).OrJWT(jwt)(http.HandlerFunc(h.Import))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/imports"+query, body)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Authorization", "Bearer oct_import")
	rec := httptest.NewRecorder()
	chain.ServeHTTP(rec, req)
	return rec
}

// An upload sent with an import-only key: imported with the key's scope
// (the service account's read scope would admit nothing), in the key's
// tenant, partial coverage, and the key's limits hold.
func TestFindingImport_ImportOnlyKey(t *testing.T) {
	tid, uid := shared.NewID(), shared.NewID()
	newKey := func(format string) *apikeydom.APIKey {
		k := apikeydom.NewAPIKey(shared.NewID(), tid, "ci import", "h", "oct_impo")
		k.SetUserID(&uid)
		k.SetScopes(apikeydom.ImportScopes())
		k.SetImportAccess(nil, format)
		return k
	}

	t.Run("imports with the key's scope, partial", func(t *testing.T) {
		// restricted=true: the service account's own data scope would
		// admit nothing; the key's import scope replaces it.
		h, ing, rig := newImportTestRig(true)
		rig.svc.SetQueue(rig.queue, findingimport.WithImportKeys(func(context.Context, shared.ID, findingimport.Caller) (ingest.ActorScope, ingest.ActorScope, error) {
			return importScope{}, importScope{}, nil
		}, nil), nil)
		body, ct := multipartBody(t, part{"file", "scan.nessus", []byte(importNessus)})
		rec := doKeyImport(t, h, newKey(""), "", body, ct)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var env findingimport.Envelope
		if err := json.Unmarshal(rig.queue.jobs[0].Payload(), &env); err != nil {
			t.Fatal(err)
		}
		if !env.Caller.ImportOnly || env.Caller.APIKeyName != "ci import" || rig.queue.jobs[0].TenantID() != tid {
			t.Fatalf("envelope caller %+v tenant %s", env.Caller, rig.queue.jobs[0].TenantID())
		}
		rig.process(t)
		if len(ing.calls) != 1 || ing.calls[0].Options.Actor != nil || ing.calls[0].CoverageType != ingest.CoverageTypePartial {
			t.Fatalf("ingest = %+v", ing.calls)
		}
	})
	t.Run("coverage=full is refused", func(t *testing.T) {
		h, ing, _ := newImportTestRig(false)
		body, ct := multipartBody(t, part{"file", "scan.nessus", []byte(importNessus)})
		rec := doKeyImport(t, h, newKey(""), "?coverage=full&asset_id="+shared.NewID().String(), body, ct)
		if rec.Code != http.StatusForbidden || len(ing.calls) != 0 {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("another format than the key's is refused", func(t *testing.T) {
		h, _, rig := newImportTestRig(false)
		body, ct := multipartBody(t, part{"file", "scan.nessus", []byte(importNessus)})
		rec := doKeyImport(t, h, newKey("ctis"), "?format=nessus", body, ct)
		if rec.Code != http.StatusForbidden || len(rig.queue.jobs) != 0 {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("a group that is gone is refused", func(t *testing.T) {
		h, _, rig := newImportTestRig(false)
		h.SetImportGroups(goneGroups{})
		k := newKey("")
		g := shared.NewID()
		k.SetImportAccess(&g, "")
		body, ct := multipartBody(t, part{"file", "scan.nessus", []byte(importNessus)})
		rec := doKeyImport(t, h, k, "", body, ct)
		if rec.Code != http.StatusForbidden || len(rig.queue.jobs) != 0 {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
	})
}

type goneGroups struct{}

func (goneGroups) FilterGroupAssetIDs(context.Context, shared.ID, shared.ID, []shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (goneGroups) GroupInTenant(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}
