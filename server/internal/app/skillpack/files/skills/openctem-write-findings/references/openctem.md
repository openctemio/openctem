# Pentest findings in OpenCTEM

## Find the campaign

`list_campaigns` shows those the person belongs to, `get_campaign` with its `campaign_id` the scope and the state. `campaign_restricted`: it is kept away from AI applications. Then write the text here in the conversation, and the person enters it on the page.

## Look for the same finding

```json
{"tool": "list_campaign_findings", "arguments": {"campaign_id": "018f5a1e-0000-7000-8000-000000000003", "search": "search page"}}
```

Search by the weakness and by the system. `get_pentest_finding` with its `finding_id` shows the text of one. Texts that the organization uses again: `list_finding_templates`.

## File the draft

The asset: `search_assets` with `query` gives its id. Not there: use `affected_targets` with the address instead of `asset_id`.

```json
{"tool": "draft_pentest_finding", "arguments": {"campaign_id": "018f5a1e-0000-7000-8000-000000000003", "title": "SQL injection in the search page of the web shop", "severity": "high", "description": "The parameter q of /search goes into a database query without protection. Without signing in, an attacker can read all orders.", "affected_targets": ["https://shop.example.com/search"], "steps_to_reproduce": ["Open /search?q=test", "Add a single quote to the value", "The answer holds a database error"], "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe_id": "CWE-89", "business_impact": "Names and addresses of all customers can leak.", "remediation_guidance": "Use parameters for the query. A filter for single characters is not enough."}}
```

`conflict` means that this title exists in the campaign: read that one. The answer is a draft; another member confirms it. You cannot change a draft afterwards, so agree on the text before.

## Numbers for the report

`campaign_report_stats` gives the counts, `list_retests` what was tested again. The prompts `exec_summary`, `finding_writeup`, `remediation_guidance` and `attack_narrative` of the connection hold the same facts ready to write from, if your application shows prompts.
