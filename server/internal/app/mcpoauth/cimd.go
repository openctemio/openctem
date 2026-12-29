package mcpoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Client ID Metadata Document fetch bounds (draft-ietf-oauth-client-id-
// metadata-document-02 §5, §8.6, §8.7).
const (
	cimdMaxBytes     = 5 * 1024
	cimdTimeout      = 5 * time.Second
	cimdDefaultCache = time.Hour
	cimdMinCache     = 5 * time.Minute
	cimdMaxCache     = 24 * time.Hour
	maxClientIDLen   = 2048
	maxClientNameLen = 120
	maxRedirectURIs  = 20
)

// ErrInvalidClientMetadata is a client metadata document that cannot be
// used. The reason is logged, never shown to the client.
var ErrInvalidClientMetadata = fmt.Errorf("%w: client metadata document is not usable", shared.ErrValidation)

// Why a document was not read. Both are ErrInvalidClientMetadata; every other
// refusal is the publisher's final answer, and no copy replaces it.
var (
	// errDocumentUnreachable: no answer of the publisher came through.
	errDocumentUnreachable = fmt.Errorf("%w: publisher not reached", ErrInvalidClientMetadata)
	// errDocumentAddress: the name leads to a private or special address and
	// was not connected to.
	errDocumentAddress = fmt.Errorf("%w: address refused", ErrInvalidClientMetadata)
)

// IsMetadataDocumentClientID reports whether a client_id is a URL, i.e. a
// Client ID Metadata Document rather than a registered identifier.
func IsMetadataDocumentClientID(clientID string) bool {
	return strings.HasPrefix(clientID, "https://") || strings.HasPrefix(clientID, "http://")
}

// ValidateMetadataDocumentURL checks a client_id URL before anything is
// fetched: https, a host, a path other than "/", no user info, query,
// fragment or dot segments.
func ValidateMetadataDocumentURL(clientID string) (*url.URL, error) {
	if len(clientID) > maxClientIDLen || strings.ContainsAny(clientID, " \t\r\n#") {
		return nil, ErrInvalidClientMetadata
	}
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery {
		return nil, ErrInvalidClientMetadata
	}
	if u.Path == "" || u.Path == "/" {
		return nil, ErrInvalidClientMetadata
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "." || seg == ".." || strings.EqualFold(seg, "%2e") || strings.EqualFold(seg, "%2e%2e") {
			return nil, ErrInvalidClientMetadata
		}
	}
	return u, nil
}

// MetadataFetcher fetches a Client ID Metadata Document.
type MetadataFetcher interface {
	Fetch(ctx context.Context, clientID string) (*mcpoauth.Client, error)
}

// HTTPMetadataFetcher fetches documents through the platform's SSRF-guarded
// client: public addresses only (checked when the connection is made, so a
// DNS answer cannot be swapped between check and use, and before a proxy is
// asked), no redirects, a
// 5 KB body and a 5 second budget.
type HTTPMetadataFetcher struct {
	client *http.Client
	now    func() time.Time
}

// NewHTTPMetadataFetcher builds the production fetcher.
func NewHTTPMetadataFetcher() *HTTPMetadataFetcher {
	// Public only, also where the installation opened a private range for its
	// own integrations: anyone may ask for a document.
	c := httpsec.RequestPolicyHTTPClient(cimdTimeout, httpsec.ForClass(httpsec.ClassIdentity))
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPMetadataFetcher{client: c, now: time.Now}
}

// newMetadataFetcherWithClient is for tests (a local TLS server).
func newMetadataFetcherWithClient(c *http.Client, now func() time.Time) *HTTPMetadataFetcher {
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPMetadataFetcher{client: c, now: now}
}

// clientMetadataDocument is the subset of RFC 7591 client metadata read
// from a document.
type clientMetadataDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ClientSecret            *string  `json:"client_secret"`
	ClientSecretExpiresAt   *int64   `json:"client_secret_expires_at"`
}

// Fetch implements MetadataFetcher.
func (f *HTTPMetadataFetcher) Fetch(ctx context.Context, clientID string) (*mcpoauth.Client, error) {
	if _, err := ValidateMetadataDocumentURL(clientID); err != nil {
		return nil, err
	}
	// No look-up here: the guarded client refuses special names and private
	// answers before it connects or asks a proxy, and only it knows whether a
	// name this server cannot look up may go to the proxy.
	return f.fetchURL(ctx, clientID)
}

// fetchURL fetches and validates a document whose URL was already checked.
func (f *HTTPMetadataFetcher) fetchURL(ctx context.Context, clientID string) (*mcpoauth.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, cimdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, ErrInvalidClientMetadata
	}
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if errors.Is(err, httpsec.ErrBlockedDestination) {
		return nil, fmt.Errorf("%w: %v", errDocumentAddress, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: fetch: %v", errDocumentUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", statusRefusal(resp.StatusCode), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cimdMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", errDocumentUnreachable, err)
	}
	if !isJSONObject(body) {
		return nil, fmt.Errorf("%w: the answer is not a JSON object", errDocumentUnreachable)
	}
	if len(body) > cimdMaxBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalidClientMetadata, cimdMaxBytes)
	}
	c, err := parseClientMetadataDocument(clientID, body)
	if err != nil {
		return nil, err
	}
	now := f.now()
	expires := now.Add(cacheLifetime(resp.Header.Get("Cache-Control")))
	c.FetchedAt, c.ExpiresAt = &now, &expires
	return c, nil
}

// statusRefusal tells an answer from something between this server and the
// publisher, or a passing fault, from the publisher's own no.
func statusRefusal(status int) error {
	switch {
	case status >= 300 && status < 400, status >= 500,
		status == http.StatusUnauthorized, status == http.StatusForbidden, status == http.StatusProxyAuthRequired,
		status == http.StatusRequestTimeout, status == http.StatusTooManyRequests:
		return errDocumentUnreachable
	}
	return ErrInvalidClientMetadata
}

// isJSONObject tells a document from the page of a blocking proxy. A body cut
// at the size limit counts by how it starts.
func isJSONObject(body []byte) bool {
	if !bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("{")) {
		return false
	}
	return len(body) > cimdMaxBytes || json.Valid(body)
}

// parseClientMetadataDocument validates a document fetched from clientID.
func parseClientMetadataDocument(clientID string, body []byte) (*mcpoauth.Client, error) {
	var doc clientMetadataDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("%w: not JSON", ErrInvalidClientMetadata)
	}
	// Simple string comparison, no normalization (CIMD §4).
	if doc.ClientID != clientID {
		return nil, fmt.Errorf("%w: client_id does not match the document URL", ErrInvalidClientMetadata)
	}
	if doc.ClientSecret != nil || doc.ClientSecretExpiresAt != nil {
		return nil, fmt.Errorf("%w: a metadata document must not carry a client secret", ErrInvalidClientMetadata)
	}
	// Public clients only: PKCE is the client's proof.
	if m := doc.TokenEndpointAuthMethod; m != "" && m != authMethodNone {
		return nil, fmt.Errorf("%w: token_endpoint_auth_method %q not supported", ErrInvalidClientMetadata, m)
	}
	if len(doc.GrantTypes) > 0 && !contains(doc.GrantTypes, "authorization_code") {
		return nil, fmt.Errorf("%w: grant_types lacks authorization_code", ErrInvalidClientMetadata)
	}
	if len(doc.ResponseTypes) > 0 && !contains(doc.ResponseTypes, "code") {
		return nil, fmt.Errorf("%w: response_types lacks code", ErrInvalidClientMetadata)
	}
	name := cleanClientName(doc.ClientName)
	if name == "" {
		return nil, fmt.Errorf("%w: client_name missing", ErrInvalidClientMetadata)
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > maxRedirectURIs {
		return nil, fmt.Errorf("%w: redirect_uris must list 1 to %d URIs", ErrInvalidClientMetadata, maxRedirectURIs)
	}
	for _, r := range doc.RedirectURIs {
		if err := mcpoauth.ValidateRedirectURI(r); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidClientMetadata, err)
		}
	}
	return &mcpoauth.Client{
		ClientID:     clientID,
		Kind:         mcpoauth.ClientKindMetadataDocument,
		Name:         name,
		RedirectURIs: doc.RedirectURIs,
	}, nil
}

// cleanClientName keeps a display name safe to show: printable characters
// only (no bidi overrides or control characters that could disguise it),
// trimmed and bounded.
func cleanClientName(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsPrint(r) && !unicode.Is(unicode.Bidi_Control, r) && !showsBlank(r) {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len([]rune(out)) > maxClientNameLen {
		out = string([]rune(out)[:maxClientNameLen])
	}
	return out
}

// cacheLifetime reads max-age from Cache-Control, bounded to [5 min, 24 h];
// no-store/no-cache keep the minimum, no header the default (1 h).
func cacheLifetime(cc string) time.Duration {
	if cc == "" {
		return cimdDefaultCache
	}
	d := cimdDefaultCache
	for _, part := range strings.Split(cc, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		switch {
		case p == "no-store" || p == "no-cache":
			return cimdMinCache
		case strings.HasPrefix(p, "max-age="):
			if n, err := strconv.Atoi(strings.TrimPrefix(p, "max-age=")); err == nil {
				d = time.Duration(n) * time.Second
			}
		}
	}
	if d < cimdMinCache {
		return cimdMinCache
	}
	if d > cimdMaxCache {
		return cimdMaxCache
	}
	return d
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// resolveClient returns the client for clientID: a metadata document is
// served from the stored copy while it is fresh and read again when it is not
// (documentOf); a registered client is read from the store. Unknown, unusable or
// blocked clients are errors.
//
// A fetched document is never stored here: the authorization endpoint is
// unauthenticated, so storing would let anyone fill the client registry the
// administrators see. It is pending: it travels with the authorization request
// and is stored when a signed-in person approves it.
func (s *Service) resolveClient(ctx context.Context, clientID string) (*resolvedClient, error) {
	if clientID == "" || len(clientID) > maxClientIDLen {
		return nil, ErrInvalidClientMetadata
	}
	stored, err := s.repo.GetClientByClientID(ctx, clientID)
	if err != nil && !errors.Is(err, mcpoauth.ErrNotFound) {
		return nil, err
	}
	now := s.now()
	if stored != nil && stored.BlockedAt != nil {
		return nil, errClientBlocked
	}
	if !IsMetadataDocumentClientID(clientID) {
		if stored == nil {
			return nil, mcpoauth.ErrNotFound
		}
		return &resolvedClient{client: stored}, nil
	}
	if stored != nil && stored.ExpiresAt != nil && now.Before(*stored.ExpiresAt) {
		return &resolvedClient{client: stored, document: mcpoauth.DocumentPublished}, nil
	}
	if s.fetcher == nil {
		return nil, ErrInvalidClientMetadata
	}
	doc, source, err := s.documentOf(ctx, clientID, stored)
	if err != nil {
		// The client_id is caller input: line breaks are removed before it
		// reaches the log.
		s.log.Info("mcp oauth: client metadata document refused",
			"client_id", oneLine(clientID), "reason", oneLine(err.Error()))
		return nil, errDocumentUnread
	}
	if stored != nil {
		// Keep the link to the stored row so a later block still applies.
		doc.ID = stored.ID
		doc.BlockedAt = stored.BlockedAt
	}
	return &resolvedClient{client: doc, pending: true, document: source}, nil
}

var (
	errClientBlocked = errors.New("client blocked")
	// errDocumentUnread is a document that could not be fetched or used. One
	// error for every reason: the person is not told which, because the
	// request needs no sign-in and the reason describes the network.
	errDocumentUnread = fmt.Errorf("%w: not read", ErrInvalidClientMetadata)
)

// oneLine strips line breaks so a value cannot forge log lines.
func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	return strings.ReplaceAll(s, "\r", "")
}
