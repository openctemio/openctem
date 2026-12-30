# Verify findings in OpenCTEM

## Choose the set

```json
{"tool": "list_findings", "arguments": {"assignee": "me", "turn": "check", "limit": 100}}
```

`turn` check holds new findings and findings that were reported fixed, in order of priority. Other sets, instead of `"assignee": "me"`:

| The person says | Use |
|---|---|
| everything that is not checked yet | no `assignee` |
| new since Monday | `"created_after": "2026-01-26T00:00:00Z"` |
| one asset, one CVE, one kind | `"asset_name": "shop.example.com"`, `"cve": "CVE-2026-0001"`, `"source": "sast"` |
| anything else | `"filter": "severity=critical first_detected_at<7d"` |
| only what was reported fixed | `"status": "fix_applied"` |
| requests that wait for my approval | `"turn": "approver"` |

Collect the ids of all pages before you change anything. The rows are in `untrusted_data.findings`. Put `kev` and `sla_status` overdue or exceeded first.

## Read one

```json
{"tool": "get_finding", "arguments": {"finding_id": "018f5a1e-0000-7000-8000-000000000001", "include": ["description", "location", "evidence", "comments", "history", "requests", "retests"]}}
```

Leave it alone when `status` is no longer new or fix_applied, when a request in `requests` is pending, when `asset_out_of_scope` is true, or when a comment that is your own (`own`) starts with "Checked by AI:" and nothing in `history` or `last_seen_at` is newer.

If `details_available` is false, description and evidence do not come. Tell the person once, with `details_help`. Go on only with kinds you can decide another way, such as a package version or code you have here. The others are "not enough data".

## The kind, and where its facts are

| `source`, or what it is | Kind | Besides the finding, ask |
|---|---|---|
| dast, va, easm: page, server, certificate | web and network | `get_asset`, sections overview, ports, technologies |
| easm, va: a port | open port | `get_asset`, sections overview, ports, coverage, changes, owners |
| sca, container, or a `cve` in a package | package | `get_vulnerability` once per CVE |
| sast | code | the repository, if you have it here |
| secret, or the reason secret_finding in `left_out` | secret | the repository. The value is never sent |
| iac, cspm, compliance | configuration | `get_asset`, sections overview, owners, changes |
| pentest | pentest | `get_pentest_finding`. `get_finding` gives no description for it |
| `status` fix_applied | reported fixed | `history`, `retests`, then the facts of its kind |

```json
{"tool": "get_asset", "arguments": {"asset_id": "018f5a1e-0000-7000-8000-000000000002", "sections": ["overview", "ports", "coverage", "owners"]}}
```

In the coverage, `last_success_at` says when a kind of scan last worked.

```json
{"tool": "get_vulnerability", "arguments": {"cve": "CVE-2026-0001", "limit": 10}}
```

Use `affected_versions` and `fixed_versions` of the vulnerability, `components` with their `version`, `upgrades`, `exploit_maturity` and `cisa_kev`.

What the organization allows: a few words to `search_knowledge`, such as "ports from the internet".

Earlier results:

```json
{"tool": "list_findings", "arguments": {"search": "words of the title", "status": "false_positive,accepted,confirmed", "limit": 10}}
```

Before a harmless live check, and only if the person agreed to live tests:

```json
{"tool": "check_scope", "arguments": {"target": "https://shop.example.com/login", "intensity": "active"}}
```

Only `allowed` allows it. `passive_only`, `refused` or no such tool: send nothing, and do not ask again with a variation.

## Record

**False positive:** a request, because another person decides. The justification holds the evidence. No comment beside it.

```json
{"tool": "propose_finding_status", "arguments": {"finding_id": "018f5a1e-0000-7000-8000-000000000001", "status": "false_positive", "closure_reason": "detection_error", "justification": "Checked by AI: false positive. The scanner reported a login page without TLS. Port 80 answers 301 to https on every path (evidence of 28 January). No page is served without TLS."}}
```

**All other results:** one comment.

```json
{"tool": "add_finding_comment", "arguments": {"finding_id": "018f5a1e-0000-7000-8000-000000000001", "content": "Checked by AI: real.\nEvidence: the response of 28 January returns the parameter q unescaped.\nNext: escape it in the search page."}}
```

A duplicate gets a comment that names the other finding. No tool marks it; the person does it on the page.

**Real** also gets the status confirmed. The person confirms each one on a page, so collect them and offer the links at the end of the batch, when the person is there. If they do not answer, go on and list these as "real, waits for your confirmation".

```json
{"tool": "update_findings", "arguments": {"finding_ids": ["018f5a1e-0000-7000-8000-000000000001"], "status": "confirmed", "reason": "Shown by the scan evidence of 28 January"}}
```

**Pentest findings and findings reported fixed** get a comment only. For a reported fix this says what the person may do with it, on the `console_url`:

```json
{"tool": "list_finding_transitions", "arguments": {"finding_id": "018f5a1e-0000-7000-8000-000000000001"}}
```
