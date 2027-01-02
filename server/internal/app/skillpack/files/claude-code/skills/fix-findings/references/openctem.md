# Fix findings in OpenCTEM

## Choose

```json
{"tool": "list_findings", "arguments": {"assignee": "me", "turn": "fix", "limit": 100}}
```

`turn` fix holds what is confirmed or in progress. Tasks group findings that belong together: `list_tasks` shows the person's own, `get_task` with its `task_id` the findings and the steps in it.

One upgrade for many findings: `list_remediation_groups`, and for a CVE the `upgrades` of the answer:

```json
{"tool": "get_vulnerability", "arguments": {"cve": "CVE-2026-0001", "limit": 25}}
```

`target` is the version to go to, `major_change` warns of a new major version, `fixes_findings` says how many it closes. Join findings of one package, or with the same title in one file, into one group.

## Read one

```json
{"tool": "get_finding", "arguments": {"finding_id": "018f5a1e-0000-7000-8000-000000000001", "include": ["description", "location", "evidence", "comments", "requests", "task"]}}
```

`advice` is the advice of the scanner. A request in `requests` that is pending: leave the finding alone.

## Start work

Set the findings of a group to in progress when you start on it, in one call, up to 200:

```json
{"tool": "update_findings", "arguments": {"changes": [{"finding_id": "018f5a1e-0000-7000-8000-000000000001", "status": "in_progress", "reason": "Upgrade of openssl in the web image"}, {"finding_id": "018f5a1e-0000-7000-8000-000000000002", "status": "in_progress", "reason": "Upgrade of openssl in the web image"}]}}
```

## Report the fix

One call for the whole group, up to 200:

```json
{"tool": "report_fix", "arguments": {"finding_ids": ["018f5a1e-0000-7000-8000-000000000001", "018f5a1e-0000-7000-8000-000000000002"], "note": "Written by AI: openssl 3.0.14 in the web image, delivered on 30 January.", "commit": "4f2a9c1"}}
```

It takes only findings that are in progress and assigned to the person, their group or their asset. A finding that is only confirmed: start work first, as above. Findings of one group that were left out come back in the answer: name them.

## Ask for an accepted risk

```json
{"tool": "propose_finding_status", "arguments": {"finding_id": "018f5a1e-0000-7000-8000-000000000001", "status": "accepted", "closure_reason": "no_fix_available", "justification": "Written by AI for the person who asks. The vendor delivers the repaired version in March. Until then the service is reachable from the office network only (firewall rule 212, seen on 29 January).", "expires_at": "2026-03-31T00:00:00Z"}}
```

`closure_reason` is one of risk_accepted, compensating_control, wont_fix, no_fix_available. The answer says whether it waits for an approver. A `conflict` means that a request waits already.

Hand-over and questions: `add_finding_comment`.
