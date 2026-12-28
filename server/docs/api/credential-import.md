# Credential Leak Import API

This document describes the API endpoints for importing and managing credential leaks.

## Overview

The Credential Import API allows you to:
- Import credential leaks from various sources (HIBP, SpyCloud, GitGuardian, etc.)
- Handle deduplication automatically based on fingerprint
- Support both JSON and CSV import formats
- Track credential status (active, resolved, false positive)
- Reopen a resolved credential when a report brings new evidence

## Endpoints

### Admin Routes (JWT Authentication)

| Method | Endpoint | Description | Permission |
|--------|----------|-------------|------------|
| GET | `/api/v1/credentials/stats` | Get credential leak statistics | credentials:read |
| GET | `/api/v1/credentials/enums` | Get available enum values | credentials:read |
| POST | `/api/v1/credentials/import` | Import credentials (JSON) | credentials:write |
| POST | `/api/v1/credentials/import/csv` | Import credentials (CSV) | credentials:write |
| GET | `/api/v1/credentials/import/template` | Download CSV template | credentials:read |
| POST | `/api/v1/credentials/{id}/reveal` | Return the plaintext secret (audited) | credentials:reveal |

### The secret value is write-only

`secret_value` is accepted on import but never returned by a read. Every read
(`GET /credentials`, `/credentials/{id}`, `/identities/...`, and the generic
`/exposures` endpoints) returns instead:

| Field | Meaning |
|-------|---------|
| `has_secret` | A secret value is stored (revealable) for this credential |
| `secret_masked` | `********`; long API keys and tokens keep a 4-character vendor prefix (`AKIA********`) |
| `secret_fingerprint` | HMAC-SHA256 of the secret under the organization's own key, derived from `APP_ENCRYPTION_KEY` with HKDF and the organization id (32 hex chars). Equal fingerprints mean the same secret leaked twice in this organization; the same secret in another organization has an unrelated fingerprint, and it cannot be brute-forced offline without the key |

Whether the value itself is kept is the organization's setting
**Settings > Leaked credentials** (`GET/PUT /api/v1/organization/settings/credentials`,
owners and administrators), with a default the platform administrator sets
(console **System > Leaked credentials**; while unset: kept on a self-managed
install, not kept on a managed service). When it is off, an import keeps only
`secret_masked`, the credential type and `secret_fingerprint`: `has_secret` is
false and reveal answers 404. Design: [credential leaks](../architecture/credential-leaks.md).

`POST /api/v1/credentials/{id}/reveal` (body empty, or `{"field": "<one of hidden_fields>"}` for an
extra field; 20 values per person in 10 minutes, then 429) returns `{"id": "...", "secret_value": "..."}`
with `Cache-Control: no-store`. It needs `findings:credentials:reveal` (owner and
admin by default; grant it to a custom role deliberately) and writes a
`credential.revealed` audit event before answering. If the audit event cannot
be written the call returns 503 and no secret.

At rest the secret is encrypted with AES-256-GCM under `APP_ENCRYPTION_KEY`
(`details.secret_value_enc`). Rows stored before this change are sealed by the
server on start (idempotent), or offline with `go run ./cmd/encrypt-credentials`.

### Sensors

Sensors have no credential ingest route (the former protocol v1 route was
retired with protocol v1).
Import credentials through the administrator routes above.

---

## Import Credentials (JSON)

### Request

```http
POST /api/v1/credentials/import
Content-Type: application/json
Authorization: Bearer <access_token>
```

### Request Body

```json
{
  "credentials": [
    {
      "identifier": "admin@company.com",
      "credential_type": "password",
      "secret_value": "P@ssw0rd123!",
      "source": {
        "type": "data_breach",
        "name": "HIBP",
        "url": "https://haveibeenpwned.com/...",
        "discovered_at": "2024-08-15T00:00:00Z"
      },
      "severity": "critical",
      "classification": "internal",
      "dedup_key": {
        "breach_name": "CompanyXYZ Breach 2024",
        "breach_date": "2024-07-01"
      },
      "context": {
        "username": "admin@company.com",
        "email": "admin@company.com",
        "domain": "company.com"
      },
      "is_verified": true,
      "is_revoked": false,
      "tags": ["critical", "production"],
      "notes": "Admin account found in breach"
    }
  ],
  "options": {
    "dedup_strategy": "update_last_seen",
    "reactivate_resolved": true,
    "auto_classify_severity": true
  },
  "metadata": {
    "source_tool": "hibp",
    "batch_id": "batch-2024-08-15",
    "description": "Monthly HIBP sync"
  }
}
```

### Response

```json
{
  "imported": 45,
  "updated": 12,
  "reactivated": 3,
  "skipped": 5,
  "errors": [],
  "details": [
    {
      "index": 0,
      "identifier": "admin@company.com",
      "action": "imported",
      "id": "550e8400-e29b-41d4-a716-446655440000"
    },
    {
      "index": 1,
      "identifier": "dev@company.com",
      "action": "updated",
      "reason": "last_seen_updated",
      "id": "550e8400-e29b-41d4-a716-446655440001"
    },
    {
      "index": 2,
      "identifier": "old@company.com",
      "action": "reactivated",
      "reason": "found_after_resolution",
      "id": "550e8400-e29b-41d4-a716-446655440002"
    },
    {
      "index": 3,
      "identifier": "fp@company.com",
      "action": "skipped",
      "reason": "marked_as_false_positive",
      "id": "550e8400-e29b-41d4-a716-446655440003"
    }
  ],
  "summary": {
    "total_processed": 65,
    "success_count": 60,
    "error_count": 0,
    "critical_count": 8,
    "reactivated_alert_sent": false
  }
}
```

`errors` lists the records that could not be stored, with their `index` and the
reason. A record with an unknown `credential_type` or `source.type` refuses the
whole request with 400 before anything is stored.

An import sends no alert. `reactivated_alert_sent` is always false, and
`notify_reactivated` and `notify_new_critical` are accepted and ignored; the
three are deprecated.

`reactivate_resolved` is true when it is left out, for JSON as for CSV. See
[when a closed leak comes back](#when-a-closed-leak-comes-back).

### Extra fields

`context.extra` takes fields this document does not know. A name cannot prove
that a value is harmless, so only these are stored readable, when their value
is a number, a yes or no, or a text of at most 200 characters: `score`,
`confidence`, `country`, `country_code`, `region`, `language`, `os`,
`operating_system`, `computer_name`, `malware_family`, `infected_at`,
`published_at`, `leaked_at`, `record_id`, `external_id`, `category`,
`hash_type`, `department`, `job_title`.

Every other field is encrypted together with the others. Reads return its name
in `details.extra_sealed_fields`, never its value. When the organization does
not keep leaked values, the value is dropped and the result says so in
`details[].not_kept`, for example `"not_kept": ["pass"]`. Send a password as
`secret_value`, not as an extra field.

---

## Import Credentials (CSV)

### Request

```http
POST /api/v1/credentials/import/csv
Content-Type: multipart/form-data
Authorization: Bearer <access_token>
```

### Query Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `dedup_strategy` | string | `update_last_seen` | How to handle duplicates |
| `reactivate_resolved` | bool | `true` | Reopen a resolved credential when a row brings new evidence |
| `auto_classify_severity` | bool | `true` | Auto-determine severity |

### CSV Format

Required columns:
- `identifier` - The credential identifier (email, username, API key name)
- `credential_type` - Type of credential
- `source_type` - Source where found

Optional columns:
- `secret_value` - The actual leaked credential value (password, API key, etc.)
- `source_name` - Name of the source tool
- `severity` - Severity level
- `classification` - Internal/external/partner/vendor
- `username`, `email`, `domain` - Context information
- `breach_name`, `breach_date` - For data breach sources
- `repository`, `file_path`, `commit_hash` - For code sources
- `discovered_at` - Discovery date (YYYY-MM-DD or ISO8601)
- `is_verified`, `is_revoked` - Status flags
- `tags` - Comma-separated tags
- `notes` - Additional notes

### Rows that cannot be read

A row with an unknown type or a date that is not a date is not imported; the
other rows are. Each refused row is in `errors` with its `row` (the header is
row 1, as in a spreadsheet) and the column to correct. The value itself is not
repeated: when columns are shifted it may be a password.

```json
{ "index": 5, "row": 7, "identifier": "an.vo@example.com", "error": "discovered_at is not a date (YYYY-MM-DD)" }
```

`breach_date` takes `YYYY-MM-DD`, `YYYY-MM` or `YYYY`. When no row can be read
the answer is 422 `VALIDATION_FAILED`, with the first 50 rows in `details`.

### Example CSV

```csv
identifier,credential_type,secret_value,source_type,source_name,severity,classification,username,domain,breach_name,breach_date,tags,notes
admin@company.com,password,P@ssw0rd123!,data_breach,HIBP,critical,internal,admin@company.com,company.com,CompanyXYZ Breach,2024-07-01,"critical,production",Admin account
api-key-prod,api_key,AKIAIOSFODNN7EXAMPLE,code_repository,GitGuardian,critical,internal,service-account,github.com/company,,,api-key-leak,Found in public repo
```

---

## Credential Types

| Type | Description | Default Severity |
|------|-------------|-----------------|
| `password` | User password | high |
| `password_hash` | Hashed password | high |
| `api_key` | Generic API key | high |
| `access_token` | OAuth/Bearer token | high |
| `refresh_token` | OAuth refresh token | high |
| `private_key` | RSA/EC private key | critical |
| `ssh_key` | SSH private key | critical |
| `certificate` | X.509 certificate with private key | high |
| `aws_key` | AWS Access Key ID + Secret | critical |
| `gcp_key` | GCP Service Account Key | critical |
| `azure_key` | Azure credentials | critical |
| `database_cred` | Database username/password | critical |
| `jwt_secret` | JWT signing secret | high |
| `encryption_key` | Symmetric encryption key | high |
| `webhook_secret` | Webhook verification secret | medium |
| `smtp_cred` | Email server credentials | medium |
| `other` | Other credential type | medium |

---

## Source Types

### Breach Sources
| Type | Description |
|------|-------------|
| `data_breach` | Public breach database (HIBP, etc.) |
| `dark_web` | Dark web monitoring |
| `paste_site` | Pastebin and similar sites |
| `underground_forum` | Hacker forums |
| `combolist` | A list of accounts and passwords put together from older breaches |

### Code Sources
| Type | Description |
|------|-------------|
| `code_repository` | Public GitHub/GitLab repos |
| `commit_history` | Git history scanning |
| `config_file` | Exposed config files |
| `log_file` | Log files |
| `ci_cd` | CI/CD logs and artifacts |
| `docker_image` | Docker layer analysis |

### Other Sources
| Type | Description |
|------|-------------|
| `phishing` | Phishing campaigns |
| `stealer_log` | What malware took from one infected computer |
| `malware` | Other malware |
| `public_bucket` | S3/GCS public buckets |
| `api_response` | API error leaks |
| `internal_report` | Manual internal findings |
| `other` | Other sources |

---

## Deduplication Strategy

| Strategy | Description |
|----------|-------------|
| `skip` | Skip duplicates entirely |
| `update_last_seen` | Only update `last_seen_at` (default) |
| `update_all` | Update all fields except fingerprint |
| `create_new` | Always create new (respects unique constraint) |

### Fingerprint Calculation

Fingerprints are calculated differently based on source type:

**For Data Breach credentials:**
```
SHA256(tenant_id + identifier + credential_type + breach_name + breach_date)
```

**For Code Repository credentials:**
```
SHA256(tenant_id + identifier + credential_type + repository + file_path + commit_hash[:8])
```

A `combolist` counts as a breach: one record per list (`breach_name`).

**For other sources, `stealer_log` among them:**
```
SHA256(tenant_id + identifier + credential_type + source_url OR paste_id)
```

For a stealer log, `source.url` is the sign-in page the password was taken
for: one record per account and page.

---

## Deduplication Scenarios

| Existing State | Found Again | `reactivate_resolved` | Action |
|----------------|-------------|----------------------|--------|
| (not exists) | New | - | **INSERT** |
| `active` | Same | - | **UPDATE** `last_seen_at` |
| `resolved` | New evidence | `true` | **REACTIVATE** |
| `resolved` | Same record again | `true` | **SKIP**, `last_seen_at` moves |
| `resolved` | Any | `false` | **SKIP**, `last_seen_at` moves |
| `resolved` | Different breach | - | **INSERT** (new incident) |
| `accepted` | Any | - | **UPDATE** `last_seen_at` |
| `false_positive` | Any | - | **SKIP** (user decision) |

### When a closed leak comes back

A source that is read every day repeats its old records every day. A resolved
leak is reopened only when a report proves something new:

- its leak date (`breach_date`) is after the day the leak was closed, and was
  not reported before; or
- it holds a secret not reported before for this leak, and its date
  (`breach_date`, else `discovered_at`) is not before the day of closing. With
  no date at all it counts as new.

A date in the future, or one that names only a year or a month, is no proof.
A secret not reported before that does not reopen the leak is not stored. The
record's `reason` says so in words (`older password, leak stays closed`; `new
password, reopening is turned off, leak stays closed`), and the leak's history
gets one entry without the secret. The same holds for an open leak that gets
another password while `dedup_strategy` keeps the stored facts (`another password
reported, not stored`); `update_all` stores it instead.

The facts that reopened the leak replace the stored ones, and the history says
what was new.

---

## Get Enum Values

### Request

```http
GET /api/v1/credentials/enums
Authorization: Bearer <access_token>
```

### Response

```json
{
  "credential_types": [
    "password", "password_hash", "api_key", "access_token", "refresh_token",
    "private_key", "ssh_key", "certificate", "aws_key", "gcp_key", "azure_key",
    "database_cred", "jwt_secret", "encryption_key", "webhook_secret", "smtp_cred", "other"
  ],
  "source_types": [
    "data_breach", "dark_web", "paste_site", "underground_forum", "combolist",
    "code_repository", "commit_history", "config_file", "log_file", "ci_cd", "docker_image",
    "phishing", "malware", "stealer_log", "public_bucket", "api_response", "internal_report", "other"
  ],
  "classifications": ["internal", "external", "partner", "vendor", "unknown"],
  "dedup_strategies": ["skip", "update_last_seen", "update_all", "create_new"],
  "severities": ["critical", "high", "medium", "low", "info"]
}
```

---

## Get Statistics

### Request

```http
GET /api/v1/credentials/stats
Authorization: Bearer <access_token>
```

### Response

```json
{
  "total": 150,
  "by_state": {
    "active": 100,
    "resolved": 35,
    "accepted": 10,
    "false_positive": 5
  },
  "by_severity": {
    "critical": 25,
    "high": 50,
    "medium": 45,
    "low": 20,
    "info": 10
  }
}
```

---


## Integration Sources

| Source | Format | Notes |
|--------|--------|-------|
| Have I Been Pwned | JSON | Domain search API |
| SpyCloud | JSON | Enterprise API |
| GitGuardian | JSON | Secrets detection |
| TruffleHog | JSON | CLI output |
| Betterleaks | JSON/SARIF | CLI output |
| AWS Macie | JSON | S3 findings |
| Manual | CSV/JSON | File upload |

---

## Error Codes

| Code | Description |
|------|-------------|
| `BAD_REQUEST` | Invalid request body |
| `VALIDATION_FAILED` | Field validation errors |
| `UNAUTHORIZED` | Missing or invalid authentication |
| `FORBIDDEN` | Insufficient permissions |
| `INTERNAL_ERROR` | Server error |

---

## Rate Limits

- Admin endpoints: Standard API rate limits
- Max credentials per import: 1000

---

## Best Practices

1. **Use batch imports** - Group credentials into batches of 100-500 for optimal performance
2. **Set appropriate dedup strategy** - Use `update_last_seen` for regular scans
3. **Send the leak date** - It decides whether a report reopens closed work
4. **Use batch IDs** - Track related imports with metadata.batch_id
5. **Validate before import** - Use the `/enums` endpoint to validate types
6. **Handle partial failures** - Check the `errors` array in response
