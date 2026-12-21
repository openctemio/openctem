package httpsec

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// probeTimeout bounds a connection test.
const probeTimeout = 10 * time.Second

// ErrProbeURL refuses a test address that is not an absolute https URL.
var ErrProbeURL = errors.New("enter an https:// address")

// ProbeResult is the outcome of a connection test.
type ProbeResult struct {
	Problem EgressProblem
	// Status is the HTTP status the destination answered (Problem ok).
	Status int
	// Route is the proxy (scheme://host:port) the request was sent to, ""
	// for direct.
	Route string
	// Elapsed is how long the test took.
	Elapsed time.Duration
}

// ProbeRoute sends one GET to rawURL as a client of class c would under
// routes (nil: direct), and reports the outcome without the body, the
// resolved addresses or any credential. platform marks a platform-chosen
// destination (see PlatformChosen).
func ProbeRoute(ctx context.Context, routes *Routes, c Class, platform bool, rawURL string) (ProbeResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != schemeHTTPS || u.Hostname() == "" || u.User != nil {
		return ProbeResult{}, ErrProbeURL
	}
	opts := []ClientOption{ForClass(c), UsingRoutes(routes)}
	if platform {
		opts = append(opts, PlatformChosen())
	}
	client := SafeHTTPClient(probeTimeout, opts...)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer client.CloseIdleConnections()
	res := ProbeResult{}
	if p := routes.routeFor(c); p != nil {
		res.Route = p.display
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ProbeResult{}, ErrProbeURL
	}
	start := time.Now()
	resp, err := client.Do(req)
	res.Elapsed = time.Since(start)
	if err != nil {
		res.Problem = ClassifyEgress(err)
		return res, nil
	}
	_ = resp.Body.Close()
	res.Problem, res.Status = EgressOK, resp.StatusCode
	return res, nil
}

// probeURLs are the default test address of each class: a well-known public
// endpoint of the kind of service the class reaches.
var probeURLs = map[Class]string{
	ClassSourceControl: "https://api.github.com/",
	ClassAI:            "https://api.openai.com/v1/models",
	ClassTicketing:     "https://api.atlassian.com/",
	ClassImports:       "https://api.hackerone.com/",
	ClassNotifications: "https://hooks.slack.com/",
	ClassIdentity:      "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
	ClassPublicData:    "https://github.com/openctemio/openctem/releases",
	ClassOther:         "https://s3.amazonaws.com/",
}

// DefaultProbeURL is the default test address of class c.
func DefaultProbeURL(c Class) string { return probeURLs[c] }
