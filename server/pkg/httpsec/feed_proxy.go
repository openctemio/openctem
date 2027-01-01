package httpsec

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// The legacy platform feed proxy: OPENCTEM_HTTPSEC_FEED_PROXY routes the
// public data class (the platform's own feed and release fetchers) through
// an operator proxy when no install-wide proxy is set. It is one case of the
// outbound routes (egress.go) and keeps working for existing installs.
// Design and threat model: docs/architecture/outbound-requests.md,
// "Outbound proxy".
const (
	EnvFeedProxy   = "OPENCTEM_HTTPSEC_FEED_PROXY"
	EnvFeedNoProxy = "OPENCTEM_HTTPSEC_FEED_NO_PROXY"
)

const (
	schemeHTTP   = "http"
	schemeHTTPS  = "https"
	schemeSOCKS5 = "socks5"
)

// FeedHTTPClient is the client of the platform's own feed fetchers: the
// public data class, platform-chosen destinations. Never use it for a URL an
// organization supplies.
func FeedHTTPClient(timeout time.Duration) *http.Client {
	return SafeHTTPClient(timeout, ForClass(ClassPublicData), PlatformChosen())
}

// ValidateFeedURL is CheckDestination for a platform feed URL set by the operator,
// checked at start-up: a name that does not resolve yet is accepted (the
// network may still be coming up, or only the proxy resolves outside
// names), because every fetch is checked again when it is made. A refused
// scheme, a dangerous name or an answer in a blocked range is an error.
func ValidateFeedURL(raw string) error {
	_, err := CheckDestination(context.Background(), raw, ForClass(ClassPublicData), PlatformChosen())
	if errors.Is(err, ErrUnresolvable) {
		return nil
	}
	return err
}
