package handler

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// storedOutboundError is a failure text stored on a row by a call to an
// address an organization chose (a rule source sync, a program scope sync),
// as the organization reads it. New rows hold fixed words already
// (httpsec.ClassifyOutbound); a row stored before can hold a dial error, the
// outbound guard's refusal or a resolver answer, which name what the
// platform can reach or resolve, so such text reads as "could not connect".
func storedOutboundError(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	lower := strings.ToLower(text)
	if apierror.IsTechnical(text) || strings.Contains(lower, "ssrf guard") || strings.Contains(lower, "blocked address") ||
		strings.Contains(lower, "host does not resolve") || strings.Contains(lower, "blocked hostname") {
		return httpsec.OutboundMessage(httpsec.OutboundUnreachable)
	}
	return text
}
