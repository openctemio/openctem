package handler

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/dpop"
)

// MCPResourceMetadataHandler serves the OAuth 2.0 Protected Resource Metadata
// (RFC 9728) of the MCP endpoint. An MCP client reads it to learn which
// authorization server issues tokens for the endpoint and which scopes to ask
// for (RFC-062 §4).
type MCPResourceMetadataHandler struct {
	endpoints mcpoauth.Endpoints
}

// NewMCPResourceMetadataHandler builds the handler for the given endpoints.
func NewMCPResourceMetadataHandler(e mcpoauth.Endpoints) *MCPResourceMetadataHandler {
	return &MCPResourceMetadataHandler{endpoints: e}
}

// protectedResourceMetadata is the RFC 9728 §2 document.
type protectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
	// DPoP (RFC 9449 §5.1): proofs accepted; bound tokens optional unless an
	// organization requires them.
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported"`
	DPoPBoundAccessTokensRequired bool     `json:"dpop_bound_access_tokens_required"`
}

// ServeOwn answers GET on the well-known location of one organization's own
// address: the same document, naming that address. Any well-formed id is
// answered and nothing is looked up, so it tells nothing about who exists.
func (h *MCPResourceMetadataHandler) ServeOwn(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := mcpoauth.ParseAddressKey(chi.URLParam(r, "key"))
	if !ok {
		apierror.NotFound("Page").WriteJSON(w)
		return
	}
	h.serve(w, h.endpoints.ResourceFor(tenantID))
}

// Serve answers GET on both well-known locations: the one with the MCP path
// inserted and the root fallback. The document is public, static and holds
// no tenant data, so any origin may read it (browser-based MCP clients).
//
// RFC 9728 §3.3: the resource in the document must equal the resource the
// client derived the metadata URL from; both locations describe the same
// single resource.
func (h *MCPResourceMetadataHandler) Serve(w http.ResponseWriter, _ *http.Request) {
	h.serve(w, h.endpoints.Resource)
}

func (h *MCPResourceMetadataHandler) serve(w http.ResponseWriter, resource string) {
	scopes := mcpoauth.OfferedScopes()
	names := make([]string, len(scopes))
	for i, s := range scopes {
		names[i] = string(s)
	}
	doc := protectedResourceMetadata{
		Resource:                      resource,
		AuthorizationServers:          []string{h.endpoints.Issuer},
		ScopesSupported:               names,
		BearerMethodsSupported:        []string{"header"},
		ResourceName:                  brand.Name(),
		DPoPSigningAlgValuesSupported: dpop.Algorithms,
	}
	writePublicMetadata(w, doc)
}

// writePublicMetadata writes a public, cacheable OAuth metadata document.
func writePublicMetadata(w http.ResponseWriter, doc any) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Cache-Control", "public, max-age=300")
	// Public document: readable from any origin, never with credentials.
	hdr.Set("Access-Control-Allow-Origin", "*")
	hdr.Del("Access-Control-Allow-Credentials")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(doc)
}
