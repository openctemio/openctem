// Package notifier provides clients for sending notifications to various providers.
package notifier

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Message represents a notification message.
type Message struct {
	Title       string            // Message title/subject
	Body        string            // Main message body
	Severity    string            // critical, high, medium, low
	URL         string            // Optional link URL
	Fields      map[string]string // Additional fields to display
	Color       string            // Optional color (hex)
	FooterText  string            // Optional footer text
	IconURL     string            // Optional icon URL
	Attachments []Attachment      // Optional attachments

	// IdempotencyKey is an opaque identifier the sender uses for
	// provider-side deduplication (F-6). When non-empty, HTTP-based
	// providers (Slack, Teams, generic webhook) attach it as the
	// Idempotency-Key header so the receiving system can reject a
	// duplicate delivery that follows a worker crash + UnlockStale
	// re-queue. Providers that do not support dedup can ignore it.
	IdempotencyKey string

	// EventType is the catalog type of the event (new_finding,
	// sensor.offline, ...; pkg/domain/integration AllEventTypes) and
	// EventVersion the version of its payload. The generic webhook sends
	// them so a receiver can route on the type; empty for a test message.
	EventType    string
	EventVersion int
	// OccurredAt is when the event was recorded (zero: now).
	OccurredAt time.Time
	// FindingID is the finding an automation's message is about. Only the
	// generic webhook sends it.
	FindingID string

	// Card is the structured message of an event delivery (pkg/notifymsg).
	// When set, every provider renders the card and Title/Body are its
	// plain-text form; when nil (test and direct messages) the legacy
	// Title/Body/Fields layout is used.
	Card *notifymsg.Card
}

// Attachment represents a message attachment.
type Attachment struct {
	Title string
	Text  string
	Color string
	URL   string
}

// SendResult represents the result of sending a notification.
type SendResult struct {
	Success   bool
	MessageID string // Provider-specific message ID
	Error     string
	// Cause is the error behind Error, when the client has one. It can quote
	// the remote server: classify it, never show it.
	Cause error
}

// Client defines the interface for notification providers.
type Client interface {
	// Send sends a notification message.
	Send(ctx context.Context, msg Message) (*SendResult, error)

	// TestConnection tests the notification configuration.
	TestConnection(ctx context.Context) (*SendResult, error)

	// Provider returns the provider name.
	Provider() string
}

// Config holds the configuration for creating a notification client.
type Config struct {
	Provider    Provider
	WebhookURL  string       // For Slack, Teams, generic webhook
	BotToken    string       // For Telegram, Slack (bot token)
	ChatID      string       // For Telegram
	ChannelID   string       // For Slack
	APIEndpoint string       // Custom API endpoint
	Email       *EmailConfig // For Email (SMTP)

	// Splunk HEC. Token is the secret (HEC token); WebhookURL holds the
	// collector endpoint (e.g. https://splunk:8088). Index/Sourcetype are
	// optional routing hints written into the HEC envelope.
	Token      string // For Splunk HEC (HTTP Event Collector token)
	Index      string // For Splunk HEC (optional target index)
	Sourcetype string // For Splunk HEC (optional sourcetype; defaults to openctem:notification)

	// SigningSecrets sign every generic webhook delivery (pkg/webhooksig):
	// the current secret first, then one still in its rotation overlap.
	// Empty: the delivery is unsigned.
	SigningSecrets []string

	// AllowLoopback disables the SSRF guard's private-IP block. Only
	// set true in unit tests that target httptest.NewServer (binds to
	// 127.0.0.1). Production tenants MUST NOT set this — WebhookURL
	// is tenant-controlled and the guard is the sole defense against
	// IMDS / internal-network exfil. Default zero-value is safe.
	AllowLoopback bool

	// ProductName and ProductURL are the instance brand
	// (docs/architecture/brand.md), named in test messages and email footers.
	// Set by the ClientFactory; empty means the default brand.
	ProductName string
	ProductURL  string
}

func (c Config) productName() string {
	if c.ProductName == "" {
		return brand.DefaultName
	}
	return c.ProductName
}

// Provider represents a notification provider.
type Provider string

const (
	ProviderSlack    Provider = "slack"
	ProviderTeams    Provider = "teams"
	ProviderTelegram Provider = "telegram"
	ProviderWebhook  Provider = "webhook"
	ProviderEmail    Provider = "email"
	ProviderSplunk   Provider = "splunk"
)

// Severity constants.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// String returns the string representation of the provider.
func (p Provider) String() string {
	return string(p)
}

// ClientFactory creates notification clients for different providers.
type ClientFactory struct {
	product    string
	productURL string
}

// SetBrand names the instance brand in every client this factory creates.
func (f *ClientFactory) SetBrand(b brand.Brand) {
	f.product, f.productURL = b.DisplayName(), b.WebsiteURL
}

// NewClientFactory creates a new ClientFactory.
func NewClientFactory() *ClientFactory {
	return &ClientFactory{}
}

// CreateClient creates a notification client based on the configuration.
// Every client it returns cleans each message first (see Message.Cleaned).
func (f *ClientFactory) CreateClient(config Config) (Client, error) {
	if config.ProductName == "" {
		config.ProductName, config.ProductURL = f.product, f.productURL
	}
	c, err := newProviderClient(config)
	if err != nil {
		return nil, err
	}
	return cleaningClient{Client: c}, nil
}

func newProviderClient(config Config) (Client, error) {
	switch config.Provider {
	case ProviderSlack:
		return NewSlackClient(config)
	case ProviderTeams:
		return NewTeamsClient(config)
	case ProviderTelegram:
		return NewTelegramClient(config)
	case ProviderWebhook:
		return NewWebhookClient(config)
	case ProviderEmail:
		return NewEmailClient(config)
	case ProviderSplunk:
		return NewSplunkClient(config)
	default:
		return nil, fmt.Errorf("unsupported notification provider: %s", config.Provider)
	}
}

// Length caps applied to notification text. Generous: they bound what a
// hostile scan target can push into a channel, not normal messages.
const (
	maxNotificationTitleRunes = 300
	maxNotificationFieldRunes = 2000
	maxNotificationBodyRunes  = 20000
)

// Cleaned returns a copy of m whose text (title, body, fields, footer,
// attachments) is valid UTF-8 without control, bidi-control or zero-width
// characters, with secrets masked (safetext.RedactSecrets, before the cut),
// and capped in length. The message's own link is left as it is. Titles, bodies and fields often carry
// finding text a scan target controls; an RLO override in a title would
// make a chat message display something other than what it says (Trojan
// Source). Provider-specific escaping (Slack mrkdwn, Telegram markdown,
// HTML e-mail) still applies on top. See RFC-040 §5.4.
func (m Message) Cleaned() Message {
	clean := func(s string, maxRunes int) string {
		return safetext.Truncate(safetext.RedactSecrets(safetext.Clean(s)), maxRunes)
	}
	m.Title = clean(m.Title, maxNotificationTitleRunes)
	m.Body = clean(m.Body, maxNotificationBodyRunes)
	m.FooterText = clean(m.FooterText, maxNotificationFieldRunes)
	if m.Fields != nil {
		fields := make(map[string]string, len(m.Fields))
		for k, v := range m.Fields {
			fields[clean(k, maxNotificationTitleRunes)] = clean(v, maxNotificationFieldRunes)
		}
		m.Fields = fields
	}
	if m.Card != nil {
		card := m.Card.Map(func(s string) string { return clean(s, maxNotificationFieldRunes) })
		m.Card = &card
	}
	if m.Attachments != nil {
		atts := make([]Attachment, len(m.Attachments))
		for i, a := range m.Attachments {
			a.Title = clean(a.Title, maxNotificationTitleRunes)
			a.Text = clean(a.Text, maxNotificationBodyRunes)
			atts[i] = a
		}
		m.Attachments = atts
	}
	return m
}

// cleaningClient sends every message through Message.Cleaned.
type cleaningClient struct {
	Client
}

// Send cleans msg and sends it with the wrapped provider client.
func (c cleaningClient) Send(ctx context.Context, msg Message) (*SendResult, error) {
	return c.Client.Send(ctx, msg.Cleaned())
}

// GetSeverityColor returns a hex color for the given severity.
func GetSeverityColor(severity string) string {
	switch severity {
	case SeverityCritical:
		return "#dc2626" // Red
	case SeverityHigh:
		return "#ea580c" // Orange
	case SeverityMedium:
		return "#ca8a04" // Yellow
	case SeverityLow:
		return "#2563eb" // Blue
	default:
		return "#6b7280" // Gray
	}
}

// GetSeverityEmoji returns an emoji for the given severity.
func GetSeverityEmoji(severity string) string {
	switch severity {
	case SeverityCritical:
		return "\U0001F534" // red circle
	case SeverityHigh:
		return "\U0001F7E0" // orange circle
	case SeverityMedium:
		return "\U0001F7E1" // yellow circle
	case SeverityLow:
		return "\U0001F535" // blue circle
	default:
		return "\U000026AA" // white circle
	}
}

// newHTTPClient is the HTTP client of every notifier: the SSRF-guarded
// client (each dial resolves once and refuses blocked ranges), with redirects
// refused. A destination that answers 3xx is a failed delivery: following it
// would hand the body and headers to a host the channel was not configured
// with. allowLoopback is for unit tests against httptest servers only.
func newHTTPClient(timeout time.Duration, allowLoopback bool) *http.Client {
	hc := httpsec.SafeHTTPClient(timeout, httpsec.ForClass(httpsec.ClassNotifications))
	if allowLoopback {
		hc = &http.Client{Timeout: timeout}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return hc
}
