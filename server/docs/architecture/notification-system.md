# Notification System Architecture

## Overview

OpenCTEM's notification system provides real-time alerts when security findings are detected. It supports multiple providers (Slack, Teams, Telegram, Email, Webhook) with severity filtering, event routing, and full audit history.

## Tech Stack

| Component | Technology |
|-----------|------------|
| Providers | Slack, Microsoft Teams, Telegram, Email (SMTP), Generic Webhook, Splunk HEC |
| Encryption | AES-256-GCM for credentials |
| Async Pattern | **Transactional Outbox** (PostgreSQL) + Polling scheduler |
| Rate Limiting | In-memory with sync.RWMutex |
| Archive | `notification_events` table with JSONB send results |

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                          NOTIFICATION SYSTEM FLOW                                │
└─────────────────────────────────────────────────────────────────────────────────┘

TRIGGER SOURCES              TRANSACTIONAL OUTBOX           ARCHIVE
───────────────              ────────────────────           ───────

┌──────────────────┐
│ VulnerabilityService │     ┌─────────────────────────┐
│ CreateFinding()      │     │  notification_outbox    │
│   └─ EnqueueInTx()   │────▶│  (transient queue)      │
└──────────────────────┘     │  - status: pending      │
                             │  - status: processing   │
┌──────────────────┐         │  - status: failed       │
│ ExposureService  │         │  - deleted on success   │
│ CreateExposure() │────────▶│                         │
└──────────────────┘         └───────────┬─────────────┘
                                         │
┌──────────────────┐                     │ Scheduler (5s polling)
│ Future Triggers  │                     │
│ - SLA breaches   │                     ▼
│ - Alert rules    │         ┌─────────────────────────┐
└──────────────────┘         │  NotificationService    │
                             │  processOutboxEntry()   │
                             │    ├─ Match integrations│
                             │    ├─ Send to providers │────▶ Slack/Teams/etc
                             │    ├─ Collect results   │
                             │    └─ Archive & delete  │
                             └───────────┬─────────────┘
                                         │
                                         ▼
                             ┌─────────────────────────┐
                             │  notification_events    │
                             │  (permanent archive)    │
                             │  - status: completed    │
                             │  - status: failed       │
                             │  - status: skipped      │
                             │  - send_results JSONB   │
                             │  - retention: 90 days   │
                             └─────────────────────────┘
```

## Flow

Same in v0.19.1 and on develop. Outgoing webhooks are a provider of this
system (there is no separate webhook sender): see "Generic webhook payload",
"Webhook signing" and "Redelivery" below.

### Enqueue and deliver

```mermaid
sequenceDiagram
  autonumber
  box Platform (tenant on every row)
    participant P as Producer service
    participant O as notification_outbox
    participant W as outbox.Scheduler and outbox.Service
    participant B as bountyprogram DeliveryResolver
    participant N as notifier.ClientFactory client
  end
  participant X as Slack, Teams, Telegram, SMTP, webhook, Splunk HEC
  P->>O: EnqueueInTx(tx, EnqueueParams) or Enqueue after the write
  loop every 5 s (processLoop)
    W->>O: FetchPendingBatch: status pending AND scheduled_at <= now,<br/>LIMIT 50 FOR UPDATE SKIP LOCKED, set processing
  end
  W->>W: ListIntegrationsWithNotification(tenant), connected only
  W->>B: Resolve(tenant, subject). Error: MarkFailed, retried
  W->>W: first pass: shouldSendToIntegration and delivery.Allows,<br/>SetDeliveries (fixed for later passes)
  W->>W: per due channel: decrypt credentials, configure, buildMessage<br/>(facts at the channel's detail level, card, template, Scrub, weblink)
  W->>N: Send (30 s context)
  N->>X: SafeHTTPClient, redirects refused, Message.Cleaned
  X-->>N: 2xx success, anything else failure
  W->>W: RecordSuccess or RecordFailure (DeliveryBackoff), Abandon if routing changed
  alt a channel still pending
    W->>O: SettleDeliveries false: pending, scheduled at the earliest retry
  else every channel delivered or dead
    W->>O: archive to notification_events, then DELETE the outbox row
  end
```

Background loops of `outbox.Scheduler` (`DefaultSchedulerConfig`): process
every 5 s (batch 50, at most 100, 2 min per batch), unlock entries locked for
more than 10 minutes every minute (`UnlockStaleEntries`), clean up every
24 hours (5 min budget). Every API process runs the scheduler; `FOR UPDATE
SKIP LOCKED` keeps one worker per entry.

### Channel delivery state

```mermaid
stateDiagram-v2
  [*] --> pending: first pass picks the channel
  pending --> success: 2xx (RecordSuccess)
  pending --> pending: failure, next_attempt_at from DeliveryBackoff
  pending --> dead: 8th failed attempt (RecordFailure)
  pending --> dead: routing no longer allows it (Abandon, no attempt counted)
  success --> [*]
  dead --> [*]
```

A channel whose integration is gone, disabled or disconnected records a
failed attempt ("integration is not connected"). An entry whose channels
cannot be resolved (integration list or routing lookup failed) takes the
entry-level path instead: `MarkFailed` retries it after 2 and then 4 minutes,
and the third failure leaves it `failed` in the outbox (kept 30 days,
**Retry** in the console queue).

## Data Flow

### 1. Transactional Outbox (Queue)

The `notification_outbox` table acts as a **transient queue**:

```sql
CREATE TABLE notification_outbox (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    event_type VARCHAR(100) NOT NULL,      -- 'new_finding', 'scan_completed'
    aggregate_type VARCHAR(100) NOT NULL,  -- 'finding', 'scan'
    aggregate_id UUID,
    title VARCHAR(500) NOT NULL,
    body TEXT,
    severity VARCHAR(20) NOT NULL,
    url VARCHAR(2000),
    metadata JSONB DEFAULT '{}',
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    scheduled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_by VARCHAR(100),
    locked_at TIMESTAMPTZ,
    retry_count INT NOT NULL DEFAULT 0,
    last_error TEXT,
    processed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deliveries JSONB NOT NULL DEFAULT '[]'  -- per-channel state (migration 003326)
);
```

**Status Lifecycle:**
```
pending → processing → pending (a channel is due for a retry)
                    ↳ [archived + DELETED once every channel is delivered or dead]
                    ↳ pending again after 2 then 4 min, then failed
                      (the channels could not be resolved; entry-level retry)
```

### Text of a pentest finding

A message to a channel says that something happened to a pentest finding, and
leaves its title, asset, reasons and notes out, whatever the channel's detail
level: they are read in the console (`channelName` and `channelNote` in
`internal/app/finding/pentest_access.go`, `NotificationFactsRepository.Finding`,
`retest.ChangeAnnouncer`).

### Delivery per channel

Each channel (integration) an event goes to has its own delivery state in
`deliveries`: `{integration_id, name, provider, status, attempts,
next_attempt_at, last_attempt_at, last_error, message_id}` with status
`pending`, `success` or `dead` (`pkg/domain/outbox/delivery.go`).

- The first pass resolves the channels: the connected integrations whose
  severity and event filters match and that the private-program routing
  allows. Later passes keep that set: an integration created after the event
  does not get it.
- A pass attempts only the channels that are due. A channel that got the
  event is never sent it again; a failed one waits its own backoff, whatever
  the other channels did. Before this, one channel's success marked the whole
  entry done and the failed channels were never retried.
- Backoff after each failure: 1 min, 5 min, 30 min, 2 h, 6 h, 12 h, 24 h, so 8
  attempts in about 45 hours, then the channel is `dead` and an ERROR is
  logged per dead channel.
- A channel whose integration is deleted, disabled or disconnected counts a
  failed attempt (it may come back in the window). A channel the routing rule
  no longer allows (the asset moved into a private program) is abandoned at
  once, never delivered.
- The entry goes back to `pending`, scheduled at the earliest channel retry,
  until every channel is terminal; then it is archived with one send result
  per channel (with its `attempts`) and deleted.
- A refused delivery is a failure: a non-2xx answer, a transport error, or a
  redirect (redirects are never followed, see Security). Before this, the
  HTTP clients reported a refused delivery as a result rather than an error
  and it was archived as a success.
- A manual retry (`POST /api/v1/notification-outbox/{id}/retry`) is accepted
  only for an entry in status `failed` or `dead`. `ResetForRetry` gives dead
  channels a fresh budget and leaves delivered ones alone, but an entry whose
  channels all ended is archived and deleted at once (`SettleDeliveries`
  marks it `completed`, never `dead`), so in practice a retry applies to
  entries that failed before their channels were resolved. A channel that
  gave up is sent again with a redelivery (below).
- When a channel ends dead, one ERROR per channel is logged ("notification
  channel dead-lettered after exhausting retries"). `alertIfDeadLettered`
  checks for an entry in status `dead`, which the per-channel path never
  sets, so it does not fire.

**What a channel did not get.** A connection test says that the address and the
credentials worked once, not that messages arrive. `GET /api/v1/integrations` and
`GET /api/v1/integrations/notifications` therefore carry `undelivered` on a
channel whose last delivery failed: `count` (messages it did not get since its
last success, within the last 7 days, tried again or given up), `error` (worded
as in the queue) and `last_at`. The next successful delivery clears it. Only
callers who may read the queue get it (`integrations:manage` and
`notifications:read`); when the queue cannot be read they get
`delivery_unknown: true` instead. The console then shows "Messages not
delivered" and counts the channel under "Needs attention". The queue's
statistics have `retrying`: the pending entries whose last attempt failed.

### 2. Notification Events (Archive)

The `notification_events` table stores **permanent audit trail**:

```sql
CREATE TABLE notification_events (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    aggregate_type VARCHAR(100) NOT NULL,
    aggregate_id UUID,
    title VARCHAR(500) NOT NULL,
    body TEXT,
    severity VARCHAR(20) NOT NULL,
    url VARCHAR(2000),
    metadata JSONB DEFAULT '{}',

    -- Processing results
    status VARCHAR(20) NOT NULL,           -- 'completed', 'failed', 'skipped'
    integrations_total INT NOT NULL,
    integrations_matched INT NOT NULL,
    integrations_succeeded INT NOT NULL,
    integrations_failed INT NOT NULL,
    send_results JSONB DEFAULT '[]',       -- Per-integration results
    last_error TEXT,
    retry_count INT NOT NULL,

    -- Timestamps
    created_at TIMESTAMPTZ NOT NULL,       -- When original event was created
    processed_at TIMESTAMPTZ NOT NULL      -- When processing completed
);
```

**Event Status:**
- `completed`: At least one integration succeeded
- `failed`: All integrations failed after retries
- `skipped`: No integrations matched filters

**Send Results JSONB Format:**
```json
[
  {
    "integration_id": "uuid",
    "name": "Slack Alerts",
    "provider": "slack",
    "status": "success",
    "message_id": "1234567890.123456",
    "sent_at": "2024-01-15T10:30:00Z"
  },
  {
    "integration_id": "uuid",
    "name": "Teams Security",
    "provider": "teams",
    "status": "failed",
    "error": "webhook returned 403",
    "sent_at": "2024-01-15T10:30:01Z"
  }
]
```

## Processing Flow

### Step 1: Enqueue in Transaction

The new-finding event is written in the finding's transaction
(`internal/app/finding/vulnerability_service.go`). Other producers
use `EnqueueInTx` where they hold the transaction, or call `Enqueue` right
after their own write, where a crash between the two can lose that one
event.

```go
// internal/app/finding/vulnerability_service.go (shape)

tx, err := s.db.BeginTx(ctx, nil)
defer func() { _ = tx.Rollback() }()

// 1. Create finding in transaction
if err := s.findingRepo.CreateInTx(ctx, tx, f); err != nil {
    return err
}

// 2. Enqueue notification in the SAME transaction (outbox.Service)
err = s.notificationService.EnqueueInTx(ctx, tx, outbox.EnqueueParams{
    TenantID:      f.TenantID(),
    EventType:     "new_finding",
    AggregateType: "finding",
    AggregateID:   &findingUUID,
    Title:         fmt.Sprintf("New %s Finding: %s", f.Severity(), toolName),
    Body:          f.Message(),
    Severity:      f.Severity().String(),
    URL:           fmt.Sprintf("/findings/%s", f.ID()),
})

// 3. Commit transaction - both finding and notification are atomic
return tx.Commit()
```

### Step 2: Scheduler Processing

The scheduler polls every 5 seconds:

```go
// internal/app/outbox/scheduler.go

func (s *Scheduler) processBatch() {
    // 1. Fetch and lock pending entries (FOR UPDATE SKIP LOCKED)
    entries, _ := s.service.ProcessOutboxBatch(ctx, workerID, batchSize)

    // Each entry is processed individually
}
```

### Step 3: Process Each Entry

`processOutboxEntry` (`internal/app/outbox/service.go`) loads the tenant's
connected notification integrations and the private-program routing, resolves
the entry's channels on its first pass, sends to each due channel, records
the outcome on that channel, and then either reschedules the entry (a channel
is pending) or archives it to `notification_events` and deletes it. See
"Delivery per channel" above.

## Retention & Cleanup

The scheduler runs cleanup daily:

| Table | Retention | Notes |
|-------|-----------|-------|
| `notification_outbox` | 7 days (completed), 30 days (failed) | Most entries deleted immediately after archive |
| `notification_events` | 90 days (configurable) | Permanent audit trail |

```go
// internal/app/outbox/scheduler.go

type SchedulerConfig struct {
    ProcessInterval        time.Duration  // 5 seconds
    CleanupInterval        time.Duration  // 24 hours
    UnlockInterval         time.Duration  // 1 minute
    BatchSize              int            // 50 (the repository caps it at 100)
    CompletedRetentionDays int            // 7
    FailedRetentionDays    int            // 30
    EventRetentionDays     int            // 90 (set to 0 for unlimited)
    StaleMinutes           int            // 10 (for unlocking)
}
```

## API Endpoints

### Tenant-Scoped Outbox API

> **Note**: These endpoints are tenant-scoped. Tenants can only view/manage their own notifications.

```
GET  /api/v1/notification-outbox          # List pending/failed entries
GET  /api/v1/notification-outbox/stats    # Get statistics
GET  /api/v1/notification-outbox/{id}     # Get single entry
POST /api/v1/notification-outbox/{id}/retry # Retry failed entry
DELETE /api/v1/notification-outbox/{id}   # Delete entry
```

**Permissions Required** (every route also needs `integrations:manage`):
- `integrations:notifications:read` for GET endpoints
- `integrations:notifications:write` for POST (retry)
- `integrations:notifications:delete` for DELETE

`GET /api/v1/integrations/{id}/notification-events` (a channel's delivery
history) needs `integrations:manage`.

**Why channel managers only:** the outbox gets a row for every event, whether
or not a channel is configured: new findings (message, asset id, owner name
and email), new assets, exposures, SLA and approval events, for the whole
organization and without data scope. Members and viewers hold
`integrations:notifications:read` for their own in-app notices; that
permission no longer opens this stream to them. Whoever holds
`integrations:manage` already decides which of these events leave for Slack,
Teams or a webhook, so the history shows them nothing new. The web console
hides *View events* and *Queue* without that permission.

### Event History API (**Planned**)

```
GET /api/v1/notification-events           # List archived events
GET /api/v1/notification-events/stats     # Get statistics
GET /api/v1/notification-events/{id}      # Get event with send results
```

## Notification Providers

### Provider Factory Pattern

```go
// internal/infra/notifier/client.go

type Client interface {
    Send(ctx context.Context, msg Message) (*SendResult, error)
    TestConnection(ctx context.Context) (*SendResult, error)
    Provider() string
}

func (f *ClientFactory) CreateClient(config Config) (Client, error) {
    switch config.Provider {
    case ProviderSlack:    return NewSlackClient(config)
    case ProviderTeams:    return NewTeamsClient(config)
    case ProviderTelegram: return NewTelegramClient(config)
    case ProviderEmail:    return NewEmailClient(config)
    case ProviderWebhook:  return NewWebhookClient(config)
    case ProviderSplunk:   return NewSplunkClient(config)
    }
}
```

### Provider Comparison

| Provider | Config | Format | Special Features |
|----------|--------|--------|------------------|
| **Slack** | Webhook URL | Slack Blocks + Attachments | Colored sidebars, emoji indicators |
| **Teams** | Webhook URL | Adaptive Cards | Container styles (attention/warning) |
| **Telegram** | Bot Token + Chat ID | Markdown + Inline Buttons | URL buttons, markdown escaping |
| **Email** | SMTP config | HTML with CSS, plain-text alternative | TLS/STARTTLS, multiple recipients |
| **Webhook** | Custom URL | JSON payload | Signed (Standard Webhooks), any endpoint |
| **Splunk** | HEC URL + token | HEC event | Index and sourcetype from metadata |

### Message format and the one SMTP stack

Every e-mail the platform sends (account mail, invitations, security notices and the notification channel) is
built and delivered by `pkg/email`; the channel in `internal/infra/notifier/email.go` has no SMTP code of its
own. It passes its relay (host, port, TLS or STARTTLS, credentials, sender) to the shared sender, so the SSRF
guard (the vetted IP is dialed), the session deadline, the TLS 1.2 floor, the fail-closed STARTTLS and the
always-verified certificate of an organization's relay are the same everywhere. Relay selection (platform relay
or organization relay) is unchanged.

The message format, defined once in `pkg/email/message.go`:

- headers: `Date`, a unique `Message-ID` on the domain of the From address, `Auto-Submitted: auto-generated`
  (so out-of-office replies do not come back), `MIME-Version`;
- `Subject` and the From display name are RFC 2047 encoded when they are not ASCII (organization names are often
  Vietnamese), and a long subject is folded;
- the body is `multipart/alternative` with a `text/plain` part (the message's `TextBody`, or generated from the
  HTML, keeping each link's target) and the `text/html` part; a message with the logo is `multipart/related`
  around that alternative; plain-text messages are a single `text/plain` part;
- text and HTML parts are quoted-printable, wrapped at 76 characters, so a long HTML line never breaks the
  998-octet limit;
- CR and LF are replaced by a space in every header value and name before encoding, so a value cannot start
  another header (Bcc, Content-Type); a custom header cannot override one the builder writes, and a custom
  header name with a space or colon is dropped.

### Mail server rules for the e-mail channel

An organization chooses the SMTP host of its e-mail channel, so the platform holds that relay to one
transport rule (`pkg/email` `ValidateTenantRelay`), applied when the channel is saved, when it is tested
and before every send:

- Every install: the port is 25, 465, 587 or 2525 (never another service), the host passes the outbound
  address guard (private and metadata ranges are blocked unless the operator allows them), and the
  certificate is always verified.
- `MANAGED_SERVICE=true` (a hosted service): the port is a submission port (465, 587 or 2525; port 25 is
  refused), a username and password are required, and TLS (465) or STARTTLS (587, 2525) is required.
  Plain-text login is never attempted.

Sign-in uses PLAIN when the server offers it after TLS, else LOGIN. On every install the user name and
password are sent only over TLS (except to a relay on the same machine). When the server offers neither
method, "Send a test email" sets `INTEGRATION_EMAIL_SIGN_IN_METHOD` with the methods it does offer (known
names only); without TLS it sets `INTEGRATION_EMAIL_SIGN_IN_NO_TLS`.

A channel that was saved before the rule and no longer passes stops sending: its status becomes
`INTEGRATION_EMAIL_RELAY_POLICY` ("Sending is stopped until you edit it and test again"), shown on the
integration, and every active owner of the organization gets an in-app notice and an e-mail through the
platform relay, once. Editing the channel to a compliant relay and testing it resumes delivery. Shipped:
the transport rules and the stop-and-notify. Designed, not shipped: sender-domain verification and the
`email.tenant_relay` mode (research 308, D12).

### Organization mail relay

An organization can send its business mail (invitation notices, member suspended or reactivated notices,
notifications, scheduled reports) through its e-mail notification channel's mail server. Tick "Also send my
organization's business mail through this server" on the channel (`org_mail` in its metadata; off for every
channel until ticked, new or saved before the flag). Turning it on needs an owner or administrator of the
organization: the right to manage integrations is not enough (403), and a request that keeps an already-on
flag, or turns it off, is open to anyone who may manage integrations.

Mail that carries a credential or proves control of an account never takes an organization relay: account
setup and set-password links, password reset, owner recovery, the first owner's link, e-mail verification and
two-factor mail use the platform relay only, whatever the organization has configured, and an organization relay
never decides whether such a link can be mailed (owner decision of 2026-10-27, research 308 D12 amendment).

The platform setting `email.tenant_relay` (console page Settings > E-mail, API `/admin/settings/email-relay`, env default
`ORG_EMAIL_RELAY_MODE`) decides whether that is allowed:

| Mode | Behaviour | Default |
|---|---|---|
| `off` | organization mail always uses the platform relay; a stored organization relay stays inactive | |
| `verified_sender` | the relay is used only when its sender address is on a DNS-verified domain of the same organization (any verification purpose) and it meets the managed transport rules | `MANAGED_SERVICE=true` |
| `on` | the relay is used as configured; the transport rule still applies | self-managed |

Plans are not modeled on the platform yet, so a hosted service has one default for every organization
(`verified_sender`). Setting `off` for free organizations arrives with the plan model. A change needs a super
admin, a fresh step-up and a reason, is audited as critical and is told to every administrator. An unreadable
stored value counts as `off`.

Mail classes:

| Class | Mail | Relay | When the organization relay cannot be used |
|---|---|---|---|
| Account security | account setup and set-password links (account setup, first owner, owner recovery), verification, password reset, password changed, welcome, MFA turned off, recovery code used, sign-in and security notices, domain managed, SSO change pending, SAML certificate expiry, support access, ownership transfer, notice that an e-mail channel was stopped | platform relay only, always (a test lists every mail method and pins its class) | not applicable |
| Organization, no credential and no exposure data | invitation notice, member suspended or reactivated | organization relay when active | falls back to the platform relay |
| Organization content | scheduled reports, e-mail about a person's own work | organization relay when active | does not fall back: the error is returned (the organization may have chosen its relay for data-handling reasons) |

Because verification mail is account security mail, an organization relay never counts as "e-mail is
available" for the sign-up verification decision.

Shipped: the mode setting, the resolver reading the stored shape (connection settings in the channel
metadata, the login from the encrypted credentials), the sender-domain rule, implicit TLS (port 465) for the
organization relay, the fallback rules and the class test. Designed, not shipped (research 308): the
activation test and owner notice on a destination change, per-organization rate limits and delivery log,
the failing state with an in-app banner, member-only recipients for organizations whose relay is off, and
per-plan defaults. The e-mail notification channel's own alerts are not yet subject to the mode.

### Generic webhook payload

```json
{
  "event_type": "new_finding",
  "event_version": 1,
  "idempotency_key": "outbox-0192…",
  "occurred_at": "2026-10-22T08:00:00Z",
  "timestamp": "2026-10-22T08:00:03Z",
  "title": "New finding",
  "body": "Severity: High\nAsset: shop.example.com (domain)\n…",
  "severity": "high",
  "url": "https://console.example.com/findings/…?org=<organization id>",
  "source": "openctem.io",
  "notification": {
    "schema": "openctem.notification/v1",
    "detail_level": "standard",
    "locale": "en",
    "headline": "New finding",
    "severity": "high",
    "organization": "Example Corp",
    "subject": {"name": "shop.example.com", "type": "domain"},
    "what": "CVE-2026-12345: Remote code execution in the upload handler",
    "why": "Known exploited (CISA KEV); EPSS 42%: likely to be exploited soon",
    "next_step": "Patch or mitigate first: it is being exploited.",
    "text": "Severity: High\n…",
    "action": {"label": "Open finding", "url": "https://console.example.com/findings/…?org=…"}
  }
}
```

- `notification` is the message for machines (schema
  `openctem.notification/v1`), with the same content as the chat message at
  the channel's detail level; empty keys are left out, `description` only at
  `full`, `items` and `more` for events about several objects. `title` is the
  headline and `body` the plain-text body. Splunk HEC events carry the same
  object.

- `ci.secret_found` is one event per CI scan that finds new secrets. It is
  about the repository asset and carries the repository name and the count
  only (RFC-051).
- `event_type` is the catalogue type (`AllEventTypes`, e.g. `new_finding`,
  `sensor.offline`, `ci.gate_failing`); a test delivery is `test`. Before
  this it was always `notification`.
- `event_version` is the payload version of that type
  (`integration.EventPayloadVersion`, 1 for every type today). An
  incompatible change to what a type sends bumps it and is listed in the
  changelog; a receiver routes on the pair.
- `idempotency_key` equals the `Idempotency-Key` header and stays the same
  across retries of one event, so a receiver can drop a duplicate.
- An automation step that sends straight to one channel
  (`notification_config.integration_id`) does not go through the outbox. Its
  `event_type` is `workflow_notification`, its `idempotency_key` is
  `automation-<uuid>`, the same for every sending of that step in that run,
  and `finding_id` is the finding the run is about. `finding_id` is absent
  when the run is not about exactly one finding, and in every other event.
  The step has no `notification` object: `title` and `body` are its own text.
- `occurred_at` is when the event was recorded; `timestamp` is when this
  attempt was sent.

### Links back to the console

Every link the platform sends to a console page names the organization it
belongs to in the `org` query parameter, the organization ID
(`server/pkg/weblink`). One rule covers every sender:

- in-app notifications: `NotificationService.Notify` adds it to the stored
  (relative) link;
- channel deliveries (e-mail, Slack, Teams, Telegram, webhook): the outbox adds
  it when the message is built, and joins the link to the console base URL
  (`SMTP_BASE_URL`), so a chat button or an e-mail gets an absolute address.
  Pending events and redeliveries get it too. A link that is not a console
  path (another host) is sent unchanged: the organization ID never goes to
  another host;
- direct e-mails (emerging-threat digest, finding approvals, scope approvals
  and attestations, CI trust alerts), CI check runs and commit statuses, Jira
  task descriptions and ticket field `finding.url`, and the links in AI agent
  tool results use `weblink.Console`.

The organization ID is used rather than the slug: it never changes, so a
renamed organization keeps working links. The console accepts a slug too.

The console reads the parameter on every page (`OrgLinkGate` in the dashboard
layout). When the signed-in person is a member of that organization and it is
not the selected one, it switches through the organization switcher's own flow
(`POST /api/auth/switch-team`: the API checks the membership and issues the
new session), says so in a toast, removes the parameter from the address and
then loads the page. Only the person's own membership list is consulted: for
an organization the person does not belong to, or an unknown one, the page
loads in the selected organization and answers with the same "not found" as
without the parameter, so a link tells nothing about whether a record or an
organization exists. The parameter grants nothing; every request is still
authorized against the session's organization and the person's data scope.
Copy-link buttons build their links the same way (`shareableLink`).

### Webhook signing

Every generic webhook delivery carries the Standard Webhooks headers
(`pkg/webhooksig`):

| Header | Value |
|---|---|
| `webhook-id` | the idempotency key (`outbox-<event id>`, or `automation-<uuid>` for the message of an automation step), the same on every retry and redelivery of the event; `msg_<uuid>` for a test delivery |
| `webhook-timestamp` | unix seconds when this attempt was sent |
| `webhook-signature` | `v1,<base64 HMAC-SHA256(key, id + "." + timestamp + "." + body)>`, one per valid secret, space separated |

- **Secret.** `whsec_` + base64 of 32 random bytes, generated by the
  platform (`POST /api/v1/integrations/{id}/signing-secret/rotate`,
  integrations:manage plus step-up, audited as
  `integration.webhook_secret_rotated`). It is returned in that response only
  (`Cache-Control: no-store`), stored encrypted with `APP_ENCRYPTION_KEY` in
  the integration's metadata (`signing_secret_encrypted`), never returned by
  a read (`GET .../signing-secret` gives only `configured`, `rotated_at`,
  `previous_valid_until`; the integration read redacts every key containing
  `secret`), and cannot be set by a caller (the metadata allowlist does not
  name it). `cmd/rekey` re-encrypts it.
- **Rotation overlap.** A rotation keeps the replaced secret signing for 24
  hours (`SigningSecretOverlap`): deliveries carry two signatures, so the
  receiver can switch without dropping any. A rotation inside an overlap
  drops the oldest secret at once; at most two ever sign.
- **No secret yet.** An integration created before signing, or never
  rotated, sends unsigned deliveries (still with `webhook-id` and
  `webhook-timestamp`). The first rotation creates the secret.
- **Fail closed.** A stored secret that does not decrypt fails the delivery
  (retried, then dead) rather than sending it unsigned to a receiver that
  verifies.
- **Test delivery.** `POST .../test-notification` is signed the same way, so
  the receiver's check can be tried before real events flow.
- **Console.** The signing secret and redelivery have no console control yet
  (API only); the console shows the delivery history (**View events**) and
  the queue.
- **No auto-disable.** A failing endpoint is never disabled: each event is
  retried on the channel backoff and then given up for that channel.
- **Receiver.** Recompute the HMAC over the raw body with the key decoded
  from the secret, compare in constant time with each `v1` signature, refuse a
  timestamp more than 5 minutes from the receiver's clock (replay window),
  and drop a `webhook-id` already processed. `webhooksig.Verify` is the
  reference check; the public docs have snippets.

### Redelivery

`POST /api/v1/integrations/{id}/deliveries/{delivery_id}/redeliver`
(integrations:manage, 30 a minute per organization, audited as
`integration.delivery_redelivered`) sends an archived event (`delivery_id` is
the id in the delivery history) again to that integration only:

- The event must be the caller's organization's (tenant-scoped lookup) and
  must list the integration in its send results; anything else is 404, one
  answer for every cause. The integration must be connected (else 400).
- It queues a new outbox entry whose only channel is that integration, with
  `metadata.redelivery_of` naming the first event. The entry goes through the
  normal pass: private-program routing is checked again, the delivery is
  signed with the current secret, retried and archived like any other.
- The redelivery keeps the original `webhook-id`, so a receiver that already
  processed the event recognises it.

### Severity Indicators

| Severity | Color | Chat marker | Teams Style |
|----------|-------|-------------|-------------|
| Critical | `#dc2626` (Red) | red circle | attention |
| High | `#ea580c` (Orange) | orange circle | warning |
| Medium | `#ca8a04` (Yellow) | yellow circle | accent |
| Low | `#2563eb` (Blue) | blue circle | good |
| Info | | white circle | |

## Security

### Credentials follow their destination

A stored secret is never sent to a destination someone else just chose. An
update (`PUT /integrations/{id}/notification`) that moves an email channel to
another SMTP host or port, or switches TLS or STARTTLS off, or moves a Splunk
channel to another `hec_url` host, is refused with 400 unless it carries new
credentials; they replace the stored ones, and nothing is saved on a refusal.
The test delivery that follows an update therefore only ever uses credentials
entered for the destination it goes to. Webhook, Slack and Teams channels
keep the destination itself as the secret, and Telegram sends its token only to
the Telegram API. Destination changes are audited at high severity.

### Destination change notice

When an integration that sends an organization's data out is added, or its
destination changes, every other active owner and administrator of the
organization gets an in-app notice (type `system_alert`, high severity, link
to Settings > Integrations). This covers notification channels (Slack, Teams,
Telegram, e-mail, generic webhook), event forwarding (Splunk HEC) and
ticketing integrations.

- **What counts.** Another webhook URL (on the same host too), another Splunk
  `hec_url`, another Telegram chat, another e-mail relay host or recipient
  list, another ticketing base URL host. A name, severity, template or
  channel-label edit sends nothing.
- **What it says.** Who, which integration, and the new host only (for a
  channel without a host, such as a chat, that the destination changed). The
  service decides after the save succeeded, from the old and the new value;
  the old value is read, compared as a digest and dropped inside that
  function. A Slack, Teams or generic webhook URL is itself the secret, so
  the host is extracted on the server and the URL, path, query, token, chat id
  and recipient addresses never reach the notice, the message values or the
  logs (`pkg/safetext.PlainHost` shows a plain host name or nothing).
- **Delivery.** In-app to each person (`TenantService.NotifyIntegrationDestination`),
  never through the organization's own channels, so a broken or redirected
  channel cannot hide the notice. The person who made the change is not told;
  neither are members, suspended or disabled administrators or other
  organizations. It is best effort: a failure is logged and never fails the
  save. No e-mail is sent. Message codes: `integration.destination.changed`,
  `.added` and their `_nohost` forms (`serverText` catalog).
- **One notice per person who changed things.** Changes by the same person
  within ten minutes (`notification.CoalesceWindow`) are one notice for each
  recipient: it lists each integration with its last host (the same integration
  again keeps one line with the last host; one added and then changed stays
  "added"). At most 20 are listed, then it says how many more there are, and
  none is dropped without being counted. A notice the recipient has read, or one
  older than the window, is never extended; another person's change is its own
  notice. It is keyed by recipient, type and the acting person's id and merged
  in the database (`NotificationRepository.CreateListMerged`: one transaction
  under an advisory lock, so changes at the same moment on two API replicas
  cannot lose an entry or create two notices), so it needs no timer and
  survives a restart. The list is the notice's `lines` message value.
- No permission or step-up rule changes; the change is audited as before.

### Credentials Encryption

All notification credentials are encrypted at rest using AES-256-GCM:

```go
// internal/app/outbox/service.go

credentials, err := s.credentialDecrypt(intg.CredentialsEncrypted())
```

**Environment Variable:** `APP_ENCRYPTION_KEY` (32-byte key, hex or base64 format)

### Outbound requests: SSRF guard, no redirects

A channel URL is chosen by the organization, so every notifier client
(`newHTTPClient` in `internal/infra/notifier/client.go`) uses
`httpsec.SafeHTTPClient`: the URL is validated when the client is built, and
every dial resolves once and refuses loopback, private, link-local, metadata
and the other blocked ranges, so DNS rebinding cannot reach them. Redirects
are refused: a 3xx answer is a failed delivery. Following one would hand the
event body and headers to a host the channel was not configured with (a
public host the guard allows, chosen by whoever controls the endpoint).

### Untrusted message text

Titles, bodies and fields often carry finding text that a scan target controls.
Every client returned by `ClientFactory.CreateClient` sends `Message.Cleaned()`
(`internal/infra/notifier/client.go`). That removes control, bidi-control and
zero-width characters (Trojan Source: an RLO override would make a message
display something other than what it says), masks secrets
(`safetext.RedactSecrets`, the redactor tickets use) and then caps lengths: 300
characters for a title, 2,000 for a field and 20,000 for a body. The message's
own link is left as it is. Each provider then
escapes its own markup: Slack mrkdwn (`&`, `<`, `>`, so no `<!channel>` or
disguised links), Telegram HTML, Teams markdown links, and `html/template`
for e-mail (see "Channel messages"). The
generic webhook sends JSON. See RFC-040 §5.4.

### Message codes

An in-app notification carries its text twice: the English `title` and `body`,
and the same text as a stable message code with typed values
(`message_code`, `message_params`; migration `20261126054042_notification_message_code`).
The redesigned web console (the `next` branch, `web/src/lib/server-text.ts`)
renders the code from its `serverText` catalog in the reader's language; the
current console, e-mail, chat and webhook deliveries keep reading the English
text.

- **Shape.** `notification.Message{Code, Params}` (`pkg/domain/notification/message.go`).
  A code is dotted lower case (`coverage.gap`, `team.added`); one code is one
  title and body pair (`serverText.<code>.title` / `.body` in the catalog).
  Values are counts, names, RFC 3339 times (a name ending `_at`), the
  well-known enums `capability`, `severity`, `role` and `finding_status`, or a
  nested message (a reason or an action, `serverText.<code>`). A digest sends
  `lines`, one message per line (`notification.Lines`).
- **Fallback.** A notice stored before the code (the column is NULL), a code
  or a nested code the web catalog does not know, or values that do not decode
  show the stored English title and body; title and body always come from the
  same source. Old coverage notices whose stored text has one of the fixed
  sentence shapes are read back to their code by the redesigned console
  (`web/src/features/notifications/lib/legacy-message.ts` on `next`); anything
  else is left as stored, never rewritten.
- **Limits and safety.** `Notify` checks the message (`Message.Validate`: the
  code pattern, values that encode as a JSON object of at most 12 KiB;
  NUL characters are removed from every value, since PostgreSQL refuses them
  in jsonb); a
  message that fails is dropped and the notice is still sent with its English
  text. The table checks the same pattern and size. Values are display text
  only: the web inserts them after the catalog string is resolved (a value
  that looks like a placeholder or a plural block stays literal), with bidi
  and control characters made visible and each value capped. Values never
  carry anything the English text does not already show to the same
  recipients; the row keeps its tenant and audience, so the code adds no new
  reader.
- **Adding a notice.** Set `Message` on `NotificationParams` next to `Title`
  and `Body`, test the code and values, and add the `serverText` entries in
  English and Vietnamese (the web test fails on keys or placeholders that
  differ between the two).

### Channel messages

Every delivery of an event is built as one card (`pkg/notifymsg.Card`,
`internal/app/outbox/message.go`) and each provider renders the card
(`internal/infra/notifier/card.go`). The layout says each thing once:

```
<severity marker> New exposure          headline: what happened, no severity, no name
Severity: High                          the severity, once
Asset: admin.example.com (subdomain)    standard and full
What: Admin panel (web interface exposed)
Why it matters: An admin or login page is reachable from the internet
Next step: Restrict access to the interface, or confirm it is meant to be public.
Organization: Example Corp
[ Open exposure ]                       the one action: a button, or one plain link
```

- The severity marker is rendered output (a coloured circle in chat, the
  colour bar or badge in Slack, Teams and e-mail), never a template variable.
- The action is the event's console link, absolute and naming the
  organization (below). It is a button in Telegram, Slack, Teams and HTML
  e-mail; the text part of an e-mail writes it once; the webhook carries it
  in `url`. It never appears in message text, so it is never defanged and
  never duplicated. Visible text carries no internal ID: UUIDs in producer
  text are removed, and the link is the only reference to the object.
- The facts are read when the message is built, inside the event's tenant
  (`postgres.NotificationFactsRepository`, every join on `tenant_id`): for a
  finding its title, CVE, KEV flag, EPSS score and asset; for an exposure its
  title, class and asset; for a discovery the listed assets with the name
  each address was resolved from (`resolves_to`). An object of another
  tenant resolves to nothing. A failed lookup never holds the alert: the
  message is built without the facts and a warning is logged.
- "Why it matters" comes from KEV (known exploited), EPSS (from 10 %) and
  the exposure class; "Next step" from the class (catalog), KEV first.
- Events about several objects list at most five ("address from name") and
  "+N more".
- Language: the organization's default language (General settings), `en` or
  `vi` (`pkg/notifymsg/locales`, a test keeps the keys and placeholders of
  both in step).
- Field order is fixed; the private-program scrubbing runs over every text
  value, the template's output included.

Each channel then escapes for its target, labels and the template's literal
text included: Telegram HTML (`html.EscapeString`, URLs inside values
defanged), Slack mrkdwn (`&`, `<`, `>`), Teams markdown links (`[`, `]`,
`\`), `html/template` for e-mail. A message without a card (a test message, or
the message step of an automation) is escaped the same way, and the addresses in
its title, body and fields are defanged in chat and e-mail; the link field of the
step is a button. Golden files per provider
(`internal/infra/notifier/testdata/golden`) and an injection corpus
(markup, mentions, disguised links, bidi overrides, braces inside values)
cover every renderer.

### Detail levels

A channel's `detail_level` decides what leaves the platform:

| Content | minimal | standard | full |
|---------|---------|----------|------|
| headline, severity, organization, the action link | yes | yes | yes |
| asset name and type, what (title, CVE, exposure class), KEV, EPSS, why it matters, the class's next step | | yes | yes |
| description (600 characters at most) | | | yes |
| secrets, evidence, request and response, credentials, owner e-mail, internal IDs | never | never | never |

A new channel is `standard`. Channels created before the levels keep what
they sent: details on became `full`, details off `minimal` (migration
`notification_detail_level`). What a level excludes is never read into the
card, so no template can reach it.

### Message templates

A template is optional; empty means the layout above. It replaces the lines
between the headline and the action: the headline, the severity marker and
the action are always rendered by the channel.

- Variables, a closed set: `title`, `severity`, `asset`, `asset_type`,
  `what`, `why`, `next_step`, `organization`, `count`, `description`.
  `{{` and `}}` write a literal brace.
- Validated on save (`POST /integrations/notifications`, `PUT
  /integrations/{id}/notification`): an unknown variable is refused with 400
  naming it, as are a stray brace, more than 2,000 characters or more than
  20 lines.
- Templates stored before the set was closed. Until 2026-11-05 a template was
  free text, and the console presets used `{severity_emoji}`, `{body}`,
  `{url}` and `{timestamp}`, which the closed set does not have, so those
  channels stopped using their template. A stored template is now read with
  these four names in their current meaning (read time only; the stored
  text is not changed): `{body}` is `{description}`, and the other three
  render empty because the channel adds the severity marker, the link and
  the time itself (so a `View details: {url}` line is dropped). Saving still
  refuses them, with a hint naming the replacement.
- A stored template that is still unusable (another unknown variable, a
  stray brace such as JSON text, over a limit) is not used: the channel gets
  the default layout, so no message shows raw braces. The operator log says
  why (`notification template not valid; default layout used`, with
  `integration_id` and `reason`: fixed text plus variable names, never the
  template text), at warn once per channel and template and at debug after
  that.
- The organization sees it too: the channel's `notification_extension`
  carries `message_template_issue` (`code`: `old_variables`,
  `unknown_variables` or `invalid`; `variables`; `default_layout`), worked
  out from the stored text on every read, with no stored state. The console
  shows it under the channel's status in the list and above the template in
  the edit dialog.
- A line whose variables are all empty is dropped, and a line that starts
  with an empty variable loses its leading spaces.
- Preview: `POST /api/v1/integrations/notifications/preview`
  (`integrations:manage`) renders sample data with the same code, for a
  level, a template, an event type and a language. It reads no organization
  data.

### Asset discovery notices

A notice of new internet-facing assets (`new_asset`,
`internal/app/assetdiscovery`) links to the assets themselves: one asset
opens that asset; several open the inventory filtered to the internet-facing
assets added in the notice's window (`first_seen_after` and
`first_seen_before`, never an id list); existing assets that became exposed
open the changes view. Addresses inside a range a provider publishes for a
front end many customers share (`edgeaddr.SharedFrontEnd`: CDN and
front-door edges, shared cloud front ends) are labelled with the provider
(`shared_count`, `shared_provider` and per item `edge_provider` in the
metadata): the headline says "N new addresses on a shared provider edge",
not "internet-facing assets", and the message says the names that resolve
to them are the organization's assets, not the addresses.

**The notice follows what each reader may see.** The assets a notice stands
for are stored with it (`notification_assets`). The inbox, the unread count and
the real-time push are built per reader and per asset: title, body, counts and
link name only the assets inside the reader's data scope, and a reader who may
see none of them gets no notice. A notice stored without its assets is shown
only to readers with no data scope. Assets still waiting for review are worded
as "to review", not as the organization's new assets. The `new_asset` channel
event carries the asset ids, so delivery is limited by the same program
visibility rules, and restricted assets are sent apart from the others.

**Owners.** When an asset has a primary or secondary owner (a person or a
team), that owner also gets an in-app notice about their own assets, under the
same preferences as any other notice.

### Grouped alerts

A channel does not get one message per finding event. Events of the same
kind about findings (`new_finding`, `finding_priority_escalated`,
`finding_fixed`, `finding_reopened`, `finding_assigned`, `sla_breach`,
`sla_warning`) that reach the same channel within a short window are sent as
one message. Every event keeps its own outbox entry and archive record; only
the delivery is grouped.

Why: a priority re-score after an EPSS, KEV or reachability update raises
many findings at once, each published as its own `finding_priority_escalated`
event (`OutboxPriorityChangePublisher`), and the worker sent each as its own
card. The stored `min_interval_minutes` never limited anything.

**Settings per channel** (`integration_notification_extensions`, console:
the channel's advanced settings, API fields of the same names):

| Setting | Default | Meaning |
|---------|---------|---------|
| `group_similar` | on | Group similar alerts. Existing channels are on too. |
| `group_window_minutes` | 2 (1 to 60) | How long a group waits before it is sent. |
| `urgent_at_once` | on | A critical item, or a finding in KEV, is sent on its own at once; at most 5 per group (`GroupUrgentPerWindow`), later ones join the group. |

**How** (`internal/app/outbox/group.go`, `postgres.NotificationGroupRepository`,
migration `notification_grouping`):

1. The worker resolves an event's channels as before. For a channel that
   groups this kind of event, the delivery is written to the channel's open
   group (`notification_groups`, one open group per channel and event type;
   the item in `notification_group_items`) and marked `grouped` with the
   group id. The whole worker batch is written in one transaction per group.
   A redelivery and the message of a group are never grouped. If the group
   cannot be written, the event is sent on its own (never lost).
2. The same finding again within the window (a flap, or a second raise)
   updates its item to the latest event and counts the events folded into
   it (`update_count`).
3. A group is due when its window ends, or at once when it holds 25 items
   (`GroupEarlyFlushItems`). A group opened within the window after the
   previous one of the channel was sent is a **burst** group: it is not sent
   at the item limit, but when no item arrived for one window, and at the
   latest 15 minutes after it opened (`GroupMaxHold`). A re-score of
   thousands of findings is therefore at most two messages: the first full
   group and one summary.
4. The scheduler claims due groups (`FOR UPDATE SKIP LOCKED`, every tick,
   before and after its batches) and enqueues the group's message as one
   outbox entry for that channel only. Items sent alone, and raises undone
   before the send (the finding's priority is lower again, or it is gone),
   are left out. Nothing left: no message. One item: that event's own full
   card. More: an entry with aggregate type `notification_group`, retried,
   archived and redeliverable like any other.
5. While its window lasts, the worker takes up to 20 full batches per tick, so
   a burst reaches its group in seconds (measured: 5,000 raises absorbed in
   about 20 s on a test database and sent as 2 messages).

**Escalations over the flood budget.** Past 50 moves to P0 per organization
per hour (per server process), `PriorityFloodGuard` does not drop the rest:
their events carry `notification_group_only`, so a channel that takes
`finding_priority_escalated` tells them in a grouped message only (a count and
a link that opens those findings), also when grouping or "urgent at once" is
set otherwise for it. A long flood makes a summary at most every 15 minutes.
Priority changes open no ticket by themselves.

**The grouped message** (`notifymsg.BuildGroup`):

```
🟠 6 findings raised to High
Severity: High
Organization: Example Corp
http://203.0.113.10 (service)
- CVE-2024-4577: PHP 8.1.2 argument injection, High, Known exploited (CISA KEV)
- CVE-2024-2756: PHP 8.1.2 cookie bypass, High, EPSS 34%: likely to be exploited soon
app.example.com (domain)
- CVE-2023-3824: PHP 8.1.2 buffer overflow, High, EPSS 12%: likely to be exploited soon
+3 more
[ Open the list ]
```

- The headline gives the count and, when every item has the same severity,
  that severity ("raised to High"); mixed severities say "raised in
  priority" and list the counts ("2 Critical, 4 High").
- Items are listed by asset, most severe first, one line each (what,
  severity, one reason), at most 10 lines (`MaxGroupLines`), then "+N more".
- The one button opens `/findings?notification_group_id=<group>`: the
  findings list filtered to exactly the group's findings (filter field
  `notification_group_id`, read through `notification_group_items` inside the
  caller's tenant; the caller's data scope applies as on every list).
- The detail level applies: a minimal channel gets the count, severity and
  link, no names. Each listed item is checked against the private-program
  routing and scrubbed like a single message; an item the channel may no
  longer receive is not listed. No secrets, evidence or internal IDs.
- Length: every line part is capped; the Telegram text stays under 4,096
  characters (whole lines are dropped, never cut inside markup); Slack
  sections stay under 3,000; Teams and e-mail carry the same lines; the
  webhook payload adds `sections`.

**History:** each event's archive record has a send result with status
`grouped` and the `group_id`; the group's own message has its own record. A
closed group and its items are deleted with the archive's retention
(`CleanupOldEvents`).

**Security:** groups are per tenant and per channel (unique open group on
`tenant_id, integration_id, group_key`); every query filters on the tenant;
the findings lookups join on the tenant; the link filter binds the caller's
tenant. Tests: `internal/app/outbox/group_test.go`,
`internal/infra/postgres/notification_group_db_test.go` (window, item limit,
burst, urgent budget, folding, KEV, tenant isolation, the link, a 5,000-event
burst), `internal/infra/notifier/group_render_test.go` (provider limits).

### Connection test on create and update

Creating or updating a channel tests it at once and saves the result on the
channel (`status`, `status_code`, `status_message`); the request answers 201
or 200 with that state whether the test passed or not. One test is bounded to
15 seconds (`notificationTestTimeout` in `internal/app/integration/service.go`,
below the request timeout), so a relay or webhook that never answers is saved
as `error` with `INTEGRATION_UNREACHABLE` instead of the request ending in 504
with the channel saved and its state unknown. E-mail credentials must be the
JSON object of the relay settings (`smtp_host`, `smtp_port`, `from_email`,
`to_emails`, and `username`/`password` for an authenticated relay); anything
else is 400 `BAD_REQUEST` naming those fields.

### Rate Limiting

Test notifications (`POST /integrations/{id}/test-notification`) are limited
to 5 a minute per user and integration (`testNotificationRateLimiter` in
`internal/infra/http/handler/integration_handler.go`, in memory per process).
Redelivery is limited to 30 a minute per organization (burst 10).
Channel messages are not rate limited one by one: similar alerts are grouped
(above). `min_interval_minutes` is stored and returned but not enforced.

## Private program events

Before sending, the outbox worker resolves what an entry is about (its
`finding`, `asset`, `exposure` or `approval` aggregate, and the assets in
`metadata.assets`). An event about an asset that only private bug-bounty
programs list goes only to the integrations attached to one of those
programs; private program names, handles and tags are scrubbed from the
title and body for every other destination. If the decision cannot be made,
the entry fails and is retried rather than sent. See
[bounty-programs.md](bounty-programs.md#outbound-delivery-of-private-program-events)
and RFC-065 §15.4.

## Event Types

Dynamic event types stored as JSONB:

```go
// pkg/domain/integration/notification_extension.go

type EventType string

const (
    EventTypeFindings  EventType = "findings"
    EventTypeExposures EventType = "exposures"
    EventTypeScans     EventType = "scans"
    EventTypeAlerts    EventType = "alerts"
)
```

Integrations can filter which event types they receive.

Emerging-threat alerts (`emerging_threat`, `emerging_threat_digest`,
[emerging-threat-alerts.md](emerging-threat-alerts.md)) are on by default and
were added to every channel that receives `new_finding` or
`finding_priority_escalated` (migration `threat_alerts`). Their severity is a
constant (critical for an immediate alert, info for the digest), so the
severity filter does not apply; the event-type list is the switch.

The registry clients render is `integration.AllEventTypes()` (served by
`GET /api/v1/me/event-types`). A channel's severity filter applies only to
events whose severity describes a finding; `integration.SeverityFilterApplies`
lists the exempt ones (approval events, `new_asset`, `sensor.offline`), whose
severity is a constant chosen by the emitter. The outbox honours that list when
it matches an entry to a channel.

**Only emitted types are listed** (settings plan P0-08). A type goes into
`AllEventTypes()` together with its producer, which is code that enqueues or
sends a notification with that type. `tests/unit/event_type_producer_test.go`
fails on a listed type nothing emits.

These types had no producer and were removed from the catalog:

- `security_alert`, which was on by default;
- `system_error`, `asset_changed`, `asset_deleted`;
- `scan_started`, `scan_completed`, `scan_failed`;
- `finding_confirmed`, `finding_triaged`, `exposure_resolved`.

The "System Events" and "Scan Events" groups went with them. Every remaining
type belongs to a module, so a tenant with no optional modules is offered no
types. If a subscription saved earlier still lists a removed type, that entry
never matches anything. To bring a type back, add its producer in the same
change.

### Sensor events

| Event | Emitted by | When |
|---|---|---|
| `sensor.offline` | `SensorHealthController` (`internal/infra/controller/sensor_health.go`) | A tenant sensor's health goes `online` -> `offline` (no heartbeat for 90s). Once per transition: a sensor that stays offline is not re-announced on later ticks; one that reconnects and drops again is a new event. Severity `high`. On by default, like `sla_warning`: a channel whose event list the product wrote got both at upgrade, an edited list is unchanged. |

Independently of any channel, a sensor silent for more than 24 hours gives
the organization's owners and administrators one in-app notice (naming the
checks it paused) and one when it is heard again, and the platform
administrators the counts only. See
[silent sensor notices](../specs/silent-sensor-notices.md).

The same transition writes the `sensor.disconnected` audit event. Platform
sensors (no tenant) produce neither. `sensor.error` exists in the `event_types`
catalog but has no emitter: nothing in the platform sets a sensor's health to
`error`, so there is no transition to announce.

## Wiring in Main

```go
// internal/server/services.go
s.Outbox = outbox.NewService(
    repos.Outbox,
    repos.OutboxEvent,
    repos.IntegrationNotificationExt,
    s.Encryptor.DecryptString,
    log.Logger,
)
s.Outbox.SetDeliveryResolver(postgres.NewProgramDeliveryRepository(...)) // private programs
s.Outbox.SetBrand(cfg.Brand)
s.Outbox.SetLinkBase(cfg.SMTP.BaseURL)          // absolute links naming the organization
s.Outbox.SetRelayRefusedHandler(s.Integration)  // stop-and-notify for e-mail relays
s.Vulnerability.SetOutboxService(deps.DB, s.Outbox)
s.Exposure.SetOutboxService(deps.DB, s.Outbox)

// internal/server/workers.go
w.OutboxScheduler = outbox.NewScheduler(svc.Outbox, outbox.DefaultSchedulerConfig(), log)
```

## In-App Inbox (user notifications)

Separate from the outbox above, `NotificationService.Notify`
(`internal/app/integration/notification.go`) stores one row per event in
`notifications` with an audience: `user` (one user), `group` (the members of
one group) or `all` (every member of the tenant). Read state and preferences
are per user (`notification_reads`, `notification_state`,
`notification_preferences`).

### Who sees a notification

One rule decides it, applied in three places so they never disagree:

| Path | Where |
|------|-------|
| Inbox list `GET /api/v1/notifications` | `NotificationRepository.List` |
| Unread badge `GET /api/v1/notifications/unread-count` | `NotificationRepository.UnreadCount` |
| Real-time push over the WebSocket | `NotificationRepository.ListRecipients` |

A user sees a notification when they are in its audience **and** their
preferences allow it:

- `in_app_enabled = false` hides every in-app notification;
- a type in `muted_types` is hidden;
- a severity below `min_severity` is hidden (critical > high > medium > low > info).

A user with no preferences row gets the defaults (everything shown). The SQL
predicate (`preferenceFilter`) is the twin of `notification.Preferences.Allows`;
`tests/integration/notification_ws_isolation_test.go` checks every combination
against it.

A notification about a **finding** or an **asset** is shown only to owners,
administrators, roles with full data access and members whose data scope
covers the asset. A notification about a **remediation task**
(`resource_type = remediation_task`) follows the rule that decides who can open
the task: the reader must be able to read at least one of its active member
findings. The same predicate runs in all three paths, so a task title never
reaches a member outside the task's scope. A notice about a list of assets is
described under [Asset discovery notices](#asset-discovery-notices).

### Task owner notices

`TaskService` (`internal/app/remediation/task_notify.go`) tells people about a
task they own, with type `remediation_task`, one row addressed to the user or to
the owner team:

- a task is created with an owner, or its owner changes: the new owner user
  and/or team is told (a person who assigns themself is not);
- findings are moved, split off, merged or claimed from another task: the owners
  of both tasks are told, with counts and task titles only (never finding
  titles).

A person switches them off with **My remediation tasks** in Account >
Notifications.

`email_digest` (`none` / `daily` / `weekly`) is stored but no digest sender
exists yet, and no in-app notification is emailed individually, so the in-app
filters above have no email path to apply to.

### Why you got it, and folded events

`notifications.reason` says why a person got a notice about a work item (`assigned`: they are the
assignee; `watching`: they watch it); the API returns it as `reason`. Events on one finding within
10 minutes are folded into the person's unread notice of the same type (`coalesced_count`). The
recipients of finding events come from `participation.Service.Recipients`; see
[participants-and-watchers.md](./participants-and-watchers.md).

### Real-time push

Each recipient gets the notification on their own channel,
`user:{tenant_id}:{user_id}` (`notification.UserChannel`). The hub lets a
connection subscribe only to the channel of the user and tenant it
authenticated as, and delivers a user channel only to that user's
connections. Notifications are never sent on `tenant:{id}` (every member can
watch it) or `group:{id}`. The UI's notification bell subscribes to its user
channel.

The connection is opened on the UI's own origin and authenticated by the
session cookie through the tenant gates (SSO enforcement, organization IP
allowlist, active membership) and the Origin allowlist. A suspended or
removed member therefore gets no stream, and an open socket is closed when its session is
signed out or revoked, when the member is suspended, removed or changes
role, and at its token's expiry ([RFC-045](../rfcs/RFC-045-websocket-auth.md)),
so a stream never outlives the access that opened it. See
[authorization-matrix.md](./authorization-matrix.md#real-time-websocket-apiv1ws).

## Deprecation Notice

### notification_history (REMOVED)

The `notification_history` table has been **removed** in migration `000075_drop_notification_history`. It was replaced by the `notification_events` table which provides:

- **Event-centric view**: One record per notification event (vs per-integration)
- **JSONB send_results**: All integration results in one place
- **Better querying**: Filter by event type, aggregate, status
- **Cleaner architecture**: Outbox = Queue, Events = Archive

All related code (repository, service methods, API endpoints) has been removed.

### Outbound webhooks `/api/v1/webhooks` (REMOVED)

`/api/v1/webhooks` stored endpoint URLs and signing secrets, but no worker
ever delivered to them. Nothing was sent, and nothing wrote
`webhook_deliveries`. Decision B9 removed the feature: the routes,
handler, service, repository and domain package are gone. Migration `001032`
does three things:

- archives and removes the `integrations:webhooks:*` permissions and their role
  grants (the down migration restores them);
- deprecates the `integrations.webhooks` module toggle;
- keeps the `webhooks` and `webhook_deliveries` tables untouched (no data is
  destroyed).

Migration `001059` later dropped `webhook_deliveries`, which never held a row.
The `webhooks` table is still there, unread.

For outbound delivery, use a notification channel (Slack, Teams, Telegram,
email, or a custom webhook channel, all sent through the outbox) or the SIEM
integration. Inbound webhooks (`/api/v1/webhooks/incoming/*`, HMAC-verified)
are unaffected. `tests/unit/outbound_webhooks_removed_test.go` keeps the
permissions and the module toggle from coming back without a sender.

## Related Documents

- [Clean Architecture](./clean-arch.md)
- [Security policy](../../../SECURITY.md)

## Integration safety rules (all categories)

- **Request metadata is an allowlist.** A create or update may only set the
  non-secret keys `hec_url`, `index`, `sourcetype` and `channel_name` (string,
  at most 2048 characters). Every other metadata key is written by the server
  (chat ids, SMTP settings, sync state), and a request that names one is
  refused with 400. Secrets go in the encrypted credentials field, never in
  metadata (`internal/app/integration/hardening.go`).
- **Disabled stays disabled.** A test, a sync or a read (listing an SCM
  integration's repositories) never moves a disabled integration back to
  connected or error; only `POST /integrations/{id}/enable` does. Listing the
  repositories of a disabled SCM integration is refused without calling the
  provider.
- **Credentials do not follow a new host.** Changing `base_url` to another
  scheme, host or port while credentials are stored requires new credentials
  in the same request (400 otherwise), so a manager cannot point Jira or SCM at
  their own server and receive the stored token.

## Transactional e-mail language

Account and organization e-mail (verification, password reset and changed,
welcome, invitation, account setup, member suspended and reactivated, security
notices, domain managed, and the notices to owners about their organization)
renders in one language per message. Supported:
`en`, `vi`.

- **Choice.** The recipient account's language (`users.preferences.language`);
  else the default language of the organization the e-mail is sent for (tenant
  settings, General); else `en`. An unsupported value at a level is skipped.
- **Mail about one organization** (single sign-on changes, SAML certificate,
  e-mail relay, support access, ownership, domain managed) passes that
  organization, so a recipient who chose no language gets its language, also
  when they belong to several. The subject and message some callers build are
  English; only the surrounding text follows the language.
- **Tenant safety.** The organization default is read only for the tenant id the
  e-mail is already sent for. The address is looked up among accounts only
  (`auth.EmailLocaleResolver`); no search across organizations. A failed lookup
  is `en`; it never blocks or fails the send.
- **Catalog.** `server/pkg/email/locales/{en,vi}.json` hold subjects, headings,
  paragraphs, buttons and footer lines, keyed identically; values are
  placeholders (`{0}`, `{1}`) filled in one pass. The HTML layout is shared by
  all languages. User-controlled values are template data: the HTML templates
  keep `html/template` escaping, and the few catalog strings with inline markup
  escape every value. A test fails when a key or placeholder differs between
  locales or a template refers to a missing key.
- **Adding a language.** Add `locales/<code>.json` with every key, register the
  code in `mustLoadCatalog`, and add it to the tests' locale lists.

## Addresses in notices, e-mails and job logs

An address the server sends must open a page of the console. Two tests keep it so:

- `server/pkg/weblink/addresses_test.go` reads every console address in the server's code. The page must exist under `web/src/app`, and each query parameter with its value must be in `server/pkg/weblink/query_values.json`.
- `web/src/config/__tests__/server-addresses.test.ts` checks that file against the pages: the page reads the parameter, and the tab or view exists.

A page or tab that moves therefore needs three steps: the server's address (`pkg/weblink`), the list of known values, and a redirect in `web/src/config/legacy-routes.ts` for notices that are already stored.
