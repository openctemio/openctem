package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Kinds of destination notice.
const (
	DestinationChanged = "changed"
	DestinationAdded   = "added"
)

// DestinationNotifier tells an organization's other owners and
// administrators that an integration's destination changed. host is the
// destination's host only ("" when none can be shown).
type DestinationNotifier interface {
	NotifyIntegrationDestination(ctx context.Context, tenantID shared.ID, actorID, change, integrationID, integrationName, provider, host string)
}

// SetDestinationNotifier wires the destination notices.
func (s *IntegrationService) SetDestinationNotifier(n DestinationNotifier) { s.destNotifier = n }

// destination is where an integration sends, as far as a notice may say it.
// fp is compared and dropped: it is a digest of the full destination (for a
// Slack, Teams or generic webhook the URL itself is the secret) and is never
// shown, stored or logged. host is the host only, "" when none can be shown.
type destination struct {
	fp   string
	host string
}

// fingerprint digests the parts of a destination; "" when all are empty.
func fingerprint(parts ...string) string {
	if strings.Join(parts, "") == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// noticeHost is the host (with port) of a URL, or "" when none can be shown.
// It never falls back to the input: a URL that does not parse shows nothing.
func noticeHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return safetext.PlainHost(u.Host)
}

// plainHost is a bare host name (an SMTP relay), or "" when it is not one.
func plainHost(raw string) string { return safetext.PlainHost(raw) }

// notificationDestination reads where a notification channel sends. It reads
// the decrypted credentials only to compare them; they leave this function
// as a digest.
func (s *IntegrationService) notificationDestination(intg *integrationdom.Integration) destination {
	meta := intg.Metadata()
	switch intg.Provider() {
	case integrationdom.ProviderSplunk:
		raw := getStringFromMap(meta, "hec_url")
		return destination{fp: fingerprint(raw), host: noticeHost(raw)}
	case integrationdom.ProviderTelegram:
		return destination{fp: fingerprint(getStringFromMap(meta, "chat_id"))}
	case integrationdom.ProviderEmail:
		return s.emailDestination(intg)
	default: // Slack, Teams, webhook: the URL is the secret
		raw, err := s.decryptCredentials(intg)
		if err != nil {
			return destination{}
		}
		return destination{fp: fingerprint(raw), host: noticeHost(raw)}
	}
}

// emailDestination is the relay host and the recipient list; a row saved
// before the relay moved to metadata keeps both inside its credentials.
func (s *IntegrationService) emailDestination(intg *integrationdom.Integration) destination {
	meta := intg.Metadata()
	host := getStringFromMap(meta, "smtp_host")
	var to []string
	switch v := meta["to_emails"].(type) {
	case []string:
		to = append(to, v...)
	case []any:
		for _, e := range v {
			if str, ok := e.(string); ok {
				to = append(to, str)
			}
		}
	}
	if host == "" {
		if plain, err := s.decryptCredentials(intg); err == nil && plain != "" {
			var legacy EmailCredentials
			if json.Unmarshal([]byte(plain), &legacy) == nil {
				host, to = legacy.SMTPHost, legacy.ToEmails
			}
		}
	}
	for i := range to {
		to[i] = strings.ToLower(strings.TrimSpace(to[i]))
	}
	sort.Strings(to)
	host = strings.ToLower(strings.TrimSpace(host))
	return destination{fp: fingerprint(host, strings.Join(to, ",")), host: plainHost(host)}
}

// ticketingDestination is the base URL's host.
func ticketingDestination(intg *integrationdom.Integration) destination {
	return destination{fp: fingerprint(hostOf(intg.BaseURL())), host: noticeHost(intg.BaseURL())}
}

// announceDestination tells the organization's other administrators after a
// save succeeded: change when the destination differs from before, added for
// a new integration. Best effort: a failure never fails the save, and
// nothing about the destination but its host is passed on or logged.
func (s *IntegrationService) announceDestination(ctx context.Context, intg *integrationdom.Integration, actorID, change string, before *destination) {
	if s.destNotifier == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.logger.Warn("destination notice failed", "integration_id", intg.ID().String())
		}
	}()
	var after destination
	if intg.Category() == integrationdom.CategoryTicketing {
		after = ticketingDestination(intg)
	} else {
		after = s.notificationDestination(intg)
	}
	if change == DestinationChanged && (before == nil || before.fp == after.fp) {
		return
	}
	s.destNotifier.NotifyIntegrationDestination(ctx, intg.TenantID(), actorID, change, intg.ID().String(), intg.Name(), intg.Provider().String(), after.host)
}
