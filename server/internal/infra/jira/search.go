package jira

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Issue search. Jira Cloud removed /rest/api/2/search (it answers 410) in
// favor of /rest/api/2/search/jql, which
//   - refuses a query that is only an ORDER BY (every query here carries a
//     restriction),
//   - returns no total and pages by nextPageToken instead of startAt,
//   - returns only issue ids unless the fields (and properties) are asked
//     for,
//   - is not immediately consistent: an issue created a second ago may not be
//     found yet (see reconcileCreate).
//
// Jira Data Center only has the classic address. Which one a site serves is
// learned from its answers, never from its host name: the new address first;
// a 404 or 405 means the classic one, which is then used; a 410 from the
// classic one switches back to the new one. The result is kept per client.

const (
	searchModeUnknown = 0
	searchModeNew     = 1
	searchModeClassic = 2

	maxSearchPages = 10
	searchPageSize = 50
	// searchLongPageSize is the page of a list longer than
	// maxSearchPages*searchPageSize.
	searchLongPageSize = 100
)

// searchHit is one issue of a search answer.
type searchHit struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Summary   string   `json:"summary"`
		Updated   jiraTime `json:"updated"`
		IssueType struct {
			Name string `json:"name"`
		} `json:"issuetype"`
		Status struct {
			Name string `json:"name"`
		} `json:"status"`
	} `json:"fields"`
	Properties map[string]json.RawMessage `json:"properties"`
}

type searchPage struct {
	Issues        []searchHit `json:"issues"`
	NextPageToken string      `json:"nextPageToken"`
	IsLast        *bool       `json:"isLast"`
	Total         int         `json:"total"`
	StartAt       int         `json:"startAt"`
}

func upstreamStatus(err error) int {
	var us *httpsec.UpstreamStatusError
	if errors.As(err, &us) {
		return us.Status
	}
	return 0
}

// searchIssues runs a search and returns at most max issues.
func (c *Client) searchIssues(ctx context.Context, jql string, fields, properties []string, max int) ([]searchHit, error) {
	switch c.searchMode.Load() {
	case searchModeClassic:
		hits, err := c.searchClassic(ctx, jql, fields, properties, max)
		if upstreamStatus(err) == http.StatusGone {
			c.searchMode.Store(searchModeNew)
			return c.searchNew(ctx, jql, fields, properties, max)
		}
		return hits, err
	case searchModeNew:
		return c.searchNew(ctx, jql, fields, properties, max)
	}
	hits, err := c.searchNew(ctx, jql, fields, properties, max)
	switch upstreamStatus(err) {
	case 0:
		if err == nil {
			c.searchMode.Store(searchModeNew)
		}
		return hits, err
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		c.searchMode.Store(searchModeClassic)
		return c.searchClassic(ctx, jql, fields, properties, max)
	}
	return hits, err
}

func searchQuery(jql string, fields, properties []string, size int) url.Values {
	q := url.Values{}
	q.Set("jql", jql)
	if len(fields) > 0 {
		q.Set("fields", strings.Join(fields, ","))
	}
	if len(properties) > 0 {
		q.Set("properties", strings.Join(properties, ","))
	}
	q.Set("maxResults", strconv.Itoa(size))
	return q
}

// searchNew pages through /search/jql by nextPageToken.
func (c *Client) searchNew(ctx context.Context, jql string, fields, properties []string, max int) ([]searchHit, error) {
	var all []searchHit
	token := ""
	size, pages := searchPageSize, maxSearchPages
	if max > searchPageSize*maxSearchPages {
		// A long list of one field: larger pages, and as many as it takes. A
		// page may hold fewer than asked, so a page limit would cut the list
		// without a word; each page holds at least one issue.
		size, pages = searchLongPageSize, max
	}
	for page := 0; page < pages && len(all) < max; page++ {
		q := searchQuery(jql, fields, properties, min(max-len(all), size))
		if token != "" {
			q.Set("nextPageToken", token)
		}
		var out searchPage
		if err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/search/jql?"+q.Encode(), nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Issues...)
		if out.NextPageToken == "" || (out.IsLast != nil && *out.IsLast) || len(out.Issues) == 0 {
			break
		}
		token = out.NextPageToken
	}
	if len(all) > max {
		all = all[:max]
	}
	return all, nil
}

// searchClassic pages through the classic search (Data Center) by startAt.
func (c *Client) searchClassic(ctx context.Context, jql string, fields, properties []string, max int) ([]searchHit, error) {
	var all []searchHit
	for len(all) < max {
		q := searchQuery(jql, fields, properties, max-len(all))
		if len(all) > 0 {
			q.Set("startAt", strconv.Itoa(len(all)))
		}
		var out searchPage
		if err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/search?"+q.Encode(), nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Issues...)
		// The site may answer with fewer than asked; total says how many
		// there are.
		if len(out.Issues) == 0 || len(all) >= out.Total {
			break
		}
	}
	return all, nil
}

// defaultReconcileWait paces the look-ups after a create whose answer was
// lost: the search is consistent within seconds.
var defaultReconcileWait = []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}

// reconcileRoom is what must be left of the caller's deadline after the
// waiting, to answer the request.
const reconcileRoom = 3 * time.Second

// requestNeverLeft reports an error that proves the request was not sent: the
// name did not resolve, the connection was not made, the certificate was
// refused, or our own outbound guard refused the destination.
func requestNeverLeft(err error) bool {
	if errors.Is(err, httpsec.ErrBlockedDestination) || errors.Is(err, httpsec.ErrUnresolvable) {
		return true
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	switch {
	case errors.As(err, &dnsErr), errors.As(err, &certErr), errors.As(err, &unknownAuth),
		errors.As(err, &hostErr), errors.As(err, &invalidErr):
		return true
	case errors.As(err, &opErr):
		return opErr.Op == "dial"
	}
	return false
}

// createMayHaveSucceeded reports whether a failed create could still have
// created the issue: a time-out, a lost or unreadable answer, a server
// error. A refusal Jira states (a 4xx, a field refusal, a rate limit) and a
// request that never left created nothing.
func createMayHaveSucceeded(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || requestNeverLeft(err) {
		return false
	}
	var fr *FieldRejectedError
	var rl *RateLimitedError
	if errors.As(err, &fr) || errors.As(err, &rl) {
		return false
	}
	if st := upstreamStatus(err); st != 0 {
		return st >= 500
	}
	return true
}

// reconcileCreate looks for the issue a create may have made although its
// answer was lost, by the marker it carries, and returns it. nil when it
// finds none (the caller's own retry looks again, by then the search is
// consistent, before it creates anything). It stops at the first look-up that
// itself fails, and never waits past the caller's deadline less
// reconcileRoom.
func (c *Client) reconcileCreate(ctx context.Context, marker *IssueMarker) *CreateIssueResult {
	if marker == nil || !markerObjectRe.MatchString(marker.Object) {
		return nil
	}
	waits := c.reconcileWait
	if waits == nil {
		waits = defaultReconcileWait
	}
	deadline, hasDeadline := ctx.Deadline()
	for _, w := range waits {
		if hasDeadline && time.Until(deadline) < w+reconcileRoom {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(w):
		}
		hits, err := c.FindIssuesByMarker(ctx, marker.Object)
		if err != nil {
			return nil
		}
		for _, h := range hits {
			if h.Marker == *marker {
				return &CreateIssueResult{ID: h.ID, Key: h.Key, BrowseURL: h.BrowseURL}
			}
		}
	}
	return nil
}
