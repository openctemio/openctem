# How to configure Jira ticketing

Connect a tenant to **Jira Cloud** so findings and remediation campaigns can be
pushed to Jira as issues/epics, with optional **bidirectional status sync**. This
is the integration behind **Create Jira Epic** (remediation) and **Create Jira
Ticket** (a finding). Architecture: [ticketing-integration.md](../architecture/ticketing-integration.md).

> Permissions: connecting and configuring need `integrations:manage` (owners and
> administrators), a recent sign-in, and (to store the token) two-factor
> authentication on your account (`403 MFA_ENROLLMENT_REQUIRED` otherwise).
> Creating a ticket from a finding needs `findings:write`.

## 1. Create an Atlassian API token

In Atlassian (**id.atlassian.com → Security → API tokens**) create a token for the
account OpenCTEM will act as. That account must be able to browse the target
project(s) and create/transition issues in them. Jira Cloud REST auth is **basic
auth = account email + API token**.

## 2. Connect Jira in OpenCTEM

**Organization settings → Integrations → Ticketing → Connect Jira:**

- **Connection name:** e.g. "Jira Cloud".
- **Jira base URL:** your site, e.g. `https://acme.atlassian.net`.
- **Atlassian account email:** the token's account (required — a missing email
  makes the integration silently skip).
- **Default project key (optional)**: e.g. `SEC`.
- **API token:** the token from step 1 (stored encrypted).

Click **Connect**. Connecting tests the site: on failure the connection is
saved but not connected ("... was saved but could not connect: <reason>").
The row menu then offers **Test connection**, and **Update API token** (**Save
and test**) to enter a new token.

## 3. Configure mapping & sync

Open **Configure** on the connected card:

- **Default project:** picked from a live list of this connection's
  projects (`GET /integrations/{id}/jira/projects`);
  falls back to a manual text field if listing fails (bad creds / non-Cloud).
- **Issue types:** one per kind, **Findings**, **Remediation tasks** and
  **Campaigns (epic)**, chosen from the default project's types. Saving checks
  them with Jira: the type must exist in the project, must not be a sub-task
  type, and every required field must be filled (a type with required custom
  fields needs a ticket field mapping).
- **Ticket defaults & mapping:** default priority and a **Severity → Jira
  priority** grid (defaults: critical→Highest, high→High, medium→Medium,
  low→Low, info→Lowest). While the grid is on its defaults, a new ticket
  without a field mapping takes its Priority from the finding's priority
  class instead (P0→Highest, P1→High, P2→Medium, P3→Low) and uses the grid
  for a finding with no class; a grid you edited is used as it is. A field
  mapping set up with Suggest or a preset also fills Priority from the
  priority class; a finding with no class yet is sent without Priority, so
  Jira applies the project's own default. Priority is written when the
  ticket is created.
- **Outbound status names:** for a custom Jira workflow in projects without a field
  mapping (defaults: new/confirmed→To Do, in_progress→In Progress,
  fix_applied/resolved→Done).
- **Inbound status mapping:** map Jira status names → finding status. A Jira
  status may set only confirmed, in_progress or fix_applied (defaults:
  done/resolved/closed/completed/fixed/verified→fix_applied; in progress/in
  review/in development/reviewing→in_progress; open/to do/backlog/selected/
  reopened→confirmed). Duplicate, false positive and accepted are never set
  from Jira: they need a person's decision in OpenCTEM.

**Changes to Jira** (row action) says what OpenCTEM writes to existing tickets. Both
switches are off until you turn them on, and count for every project of the connection:

- **Finding moves, ticket follows:** a ticket moves with its finding, as the field mapping
  of its project says, or by the status names above without one. Off stops every move and
  its comment.
- **Check results as comments:** a retest or a scan that finds it fixed, or sees it
  again. A finding closed because its asset left the scope gets a comment only with both on.

A connection from before may move tickets only in projects with a field mapping. The dialog
then says so, and **Same everywhere** makes the other projects follow too.

Optionally set **Routing rules** from the row menu (severity / asset scope /
asset criticality / finding tags / asset groups, by name or id → project, first
match wins; a finding must meet every condition of a rule)
to fan tickets across projects. Ticket creation is idempotent — a finding already
ticketed in the target project is not re-created.

**When to create issues** (row action) limits what workflows file automatically:
severity at least (default Medium) **or** priority class at least (default P2),
always for KEV findings, and a daily limit (default 200). Findings held back show
"Not sent to Jira" on the finding, are created later if they rise above the
policy, and a person can always create one with **Create ticket**, in one press; the
dialog says that automations would not, and it is audited.
**Create the issue** picks the finding status at which the issue is filed:
**As soon as found (New)** (the default), **After triage (Confirmed)** or
**When a fix is under way (In progress)**. With a later status, a finding that
passes waits ("Not sent to Jira yet. Sent when the finding is Confirmed") and
its issue is created right after it is moved to that status; a person can
still create it by hand at any status. Use
**Preview** to see how many findings a change would let through. See
[ticket create policy](../architecture/ticket-create-policy.md).

### Ticket field mapping for a project with its own fields

When an issue type has required custom fields, or lacks fields the built-in
create sends, map them under **Settings > Integrations > Ticketing**: each connection has a
**Field mapping** button. With one mapping it opens that mapping; with several
it opens a menu with **New mapping** last; with none it opens **New field
mapping** with the site and the default project filled in. Pick the project,
the issue type and a starting point (a preset such as "Security bug", or an
empty mapping). The Mapping column says where each connection stands ("None
yet", "Findings, version 2 in use", "3 mappings, 1 not published"). The old
list address `/settings/integrations/ticketing/mappings` redirects to Ticketing,
query kept.

- The draft is fitted to the project's create screen. Preset rows for fields
  that are not on that screen (often Priority, Labels, Due date, Assignee) are
  left out, and the problems list says which, as information, not an error.
- Required fields whose name makes the meaning clear are filled in for you,
  in English or Vietnamese, in any case, with or without accents: a severity
  list from the finding severity (its options matched by name: Critical,
  High, Medium, Low, Info, or their Vietnamese names), a location, path or
  URL field from the finding location, a source field from the finding
  source, a tool or scanner field from the tool, an affected system field
  from the asset name, a due date field from the SLA deadline. Each such
  row shows **Suggested** until you **Accept** or change it. A severity level
  with no matching option is sent as the row's default, and a warning names it.
- A required field nothing matches (for example "Target Environment") stays a
  problem: press **Map this field** and pick the attribute (or a template).
  A row whose field is not on the create screen has **Remove this row**.
- **Reload from Jira** reads the create screen again and fits the draft the
  same way, as unsaved changes you review and save.
- Publish once the problems list has no errors.

## 4. (Optional) Inbound webhook for status sync

Each Jira integration has its own inbound webhook. In **Organization settings >
Integrations > Ticketing**, open the integration's menu and choose **Inbound webhook**:

1. Copy the **webhook URL** (`https://<your-console>/hooks/jira-integrations/<integration-id>`).
   The URL names this one integration, so it can only ever change findings of
   your organization.
2. Click **Generate a secret** and copy it. It is shown once: the platform stores
   it encrypted and never shows it again. Alternatively, paste the secret Jira
   generated into **Or enter the secret from Jira** (16 to 256 characters, no
   spaces).
3. In Jira (**System > WebHooks > Create a WebHook**), paste the URL and the
   secret, and select the **Issue updated** event. Jira then signs every delivery
   with `X-Hub-Signature: sha256=<HMAC-SHA256 of the body>`.

The platform refuses a delivery that is not signed with this integration's
secret, a replay of a delivery it already processed
(`X-Atlassian-Webhook-Identifier`, or the body when the header is absent), and a
delivery whose payload `timestamp` is more than an hour old. Generating or
entering a new secret stops the old one at once. Both need the
`integrations:manage` permission and a recent sign-in (step-up).

> **Upgrading:** the old organization-wide URL
> (`/api/v1/webhooks/incoming/jira?tenant=...`) and its secret endpoints are
> removed. A Jira webhook still pointed at it gets 404: recreate it with the
> integration's URL and secret as above.

Outbound (OpenCTEM to Jira) needs no webhook and works once **status sync** is on.

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| Integration "connected" but nothing pushes | **Finding moves, ticket follows** is off (default). Turn it on under Changes to Jira. |
| Project picker is empty / shows a text box | Credentials can't list projects (non-Cloud or wrong token) — enter the key manually, or fix the token. |
| Findings never get a ticket automatically | Ticket creation is on demand (Create ticket) or by a workflow's create ticket action. A workflow's finding can be held by **When to create issues** (shown as "Not sent to Jira" on the finding). |
| Inbound transitions don't reflect | The Jira webhook has no secret, another integration's secret, or the old secret after a rotation: deliveries are refused (fails closed). Set the secret again in **Inbound webhook** and in Jira. |
| Nothing happens and no error | A misconfigured integration (e.g. missing email) is skipped and logged, not surfaced — check the connection fields. |

> **GitHub Issues** is available as an alternate ticket target (`provider=github`)
> but is off unless explicitly wired — see [github-issue-ticketing.md](../architecture/github-issue-ticketing.md).
> GitHub is otherwise a *source-code* integration (SCM), not a ticketing target.
