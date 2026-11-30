# Trusted organizations

A host organization trusts a home organization, and the home accepts. Its
people can then be invited to the host as external members and sign in there
with their home's single sign-on, within the role ceiling the host sets.
Design: [RFC-058](../rfcs/RFC-058-external-members.md) §6. Code:
`internal/app/orgtrust`, `pkg/domain/orgtrust`,
`internal/infra/postgres/org_trust_repository.go`,
`internal/infra/http/handler/org_trust_handler.go`.

## Routes

All under the token singleton `/api/v1/organization/trusts`: the organization
comes from the credential, never from the path.

| Route | Who | What |
|---|---|---|
| `GET /` | owner or admin, `members:read` | Trusts this organization asked for (`outgoing`) and was asked for (`incoming`) |
| `POST /` `{home_domain, max_role, accept_home_sso, require_mfa_evidence, allow_api_keys, default_expiry_days}` | owner, step-up | Ask to trust the organization that manages `home_domain` for SSO. Always `202` with a pending request |
| `PATCH /{trust_id}` | host owner, step-up | Change the settings |
| `POST /{trust_id}/approve` `{attest_idp_mfa}` | home owner, step-up | Accept |
| `DELETE /{trust_id}` | owner of either side, step-up | Withdraw, decline or end |

A third organization gets `404` on every trust route.

## Asking answers the same for every domain

Any owner can ask, so the answer to a request must not say whether an
organization manages the domain, nor which one:

- **One answer.** Every valid domain gets `202` with the same body: the new
  request, `status: requested`, `domain` set to the domain asked for and
  `organization` empty. A malformed domain is `400` and a domain this
  organization already asked for is `409`. Neither depends on other
  organizations.
- **Requests with no home.** When no organization manages the domain, the
  request is stored with no home (`tenant_trusts.home_tenant_id` NULL). The host
  sees it like any other pending request, no other organization sees it, and it
  never becomes active (CHECK `chk_tenant_trusts_no_home`). The same happens
  for a second domain of an organization the host already has a trust with, so
  two answers never show that two domains belong to one organization.
- **The home's name after acceptance only.** The host's list, its settings
  answers and its own audit rows carry the domain asked for. The home's name
  and id appear only once the home accepted. The home sees the asking host's
  name from the start, so it can decide.
- **Declining.** A home declining a pending request detaches it: the home no
  longer sees it, and the host keeps a pending request, exactly as for a domain
  nobody manages. The host is not told. A trust made before the domain was kept
  (`home_domain` NULL) is deleted on decline instead.
- **Accept and settings edits.** Accepting is a compare-and-set on
  `status = 'requested'`, and a host's settings edit writes only the settings
  columns, matched by id, host and the `updated_at` it read (`409` on a stale
  write). A decline leaves `updated_at` alone and the edit is not matched on
  the home, so an edit the host started before a decline applies normally.
- **Work for the other side after the answer.** The home's audit row and its
  administrators' notice run after the host's answer, so the answer takes the
  same path either way.

## Limits

- **10 requests a day per host** (`orgtrustapp.MaxRequestsPerDay`), counted over
  24 hours in `tenant_trust_request_log`, so a withdrawn request still counts.
  Over the limit: `429`, for every domain alike.
- **One notice per week per pair** (`orgtrustapp.NoticeQuietPeriod`, 7 days):
  once a home was told of a request from a host, a new request from that host
  does not tell it again within the period. Withdrawing a pending request sends
  no notice.
- **200 trusts per organization**, as host or home.

The request, the limit checks and the log row commit in one transaction that
holds a per-host advisory lock, so racing requests cannot pass the daily limit.
Log rows are kept 30 days.

## What a trust does

- A trust grants nothing until accepted and admits nobody by itself: the person
  still needs an invitation.
- An active trust caps the home's people at its `max_role` (viewer or member),
  decides whether home sign-in counts as SSO here (and whether it needs MFA
  proof), and whether they may create API keys.
- Ending an active trust suspends, in the host only, every external member
  homed there (`suspended_reason = trust_revoked`).
- Every change is audited at critical severity, in the host's log and, for a
  request that reached a home, in the home's.

## Tests

- `internal/app/orgtrust/service_message_test.go`: notices, the same view for
  every domain, decline and withdraw.
- `tests/integration/org_trust_test.go` (real database, app role): isolation and
  lifecycle, byte-identical answers and lists for a managed and an unmanaged
  domain, no home name or id in the host's audit log before acceptance, the
  daily limit under racing requests, the notice quiet period, decline, and the
  constraints.
