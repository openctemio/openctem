# One hourly request budget per person for AI assistants

- Status: Agreed
- Design: [MCP authorization](../architecture/mcp-authorization.md)

## Problem

A connected AI application may send 3,600 requests an hour. The limit counts per connection and per API replica, so what
one person's applications may send grows with both. Solved when a person has one budget, whatever they connect.

## Requirements

- **R1.** All applications one person connected share 3,600 requests an hour, over every organization and API replica.
- **R2.** The limit per connection stays (3,600 an hour, 60 at once).
- **R3.** Over the budget the answer is 429 with Retry-After. Other people are not affected.
- **R4.** If the shared counter cannot be reached, each replica counts by itself: the endpoint stays up and limited.
- **R5.** API keys keep their own limit.
- **R6.** The 429 says that the budget is shared by all of the person's applications.

## Acceptance scenarios

1. **Two applications** (R1, R3): when together they reach 3,600 in the hour, then the next request of either gets 429.
2. **Another replica** (R1): then it sees the same count.
3. **Another person** (R3): then served.
4. **Counter down** (R4): then requests are served up to the replica's own limit.

## Permissions, data, interface

No permission, setting or migration. The visible change: a person with several busy applications can meet the limit
earlier than today. The release notes say so.

## Out of scope

- A separate limit for changes, and limits an organization sets itself.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R6 | `internal/infra/http/middleware`: `TestMCPCredentialAuth_PersonBudgetIsShared` |
| R2 | `internal/infra/http/middleware`: `TestMCPCredentialAuth_429CarriesRetryAfterAndRateLimitHeaders` |
| R5 | `internal/infra/http/middleware`: `TestMCPCredentialAuth_APIKeysKeepTheirOwnLimit` |
