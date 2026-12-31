---
name: openctem-write-findings
description: Writes up a vulnerability that a person found, with steps to repeat, evidence, severity and advice, and files it once as a pentest draft in OpenCTEM or as a Jira ticket. Checks first that it is not reported yet, and writes sections of a pentest report from recorded findings. Use when someone asks to write up, record, report or improve a vulnerability, a pentest finding or notes from a test or code review, or needs the summary of a pentest report, in any language, even if they do not name OpenCTEM. Not for finding new vulnerabilities, testing a system or checking findings that exist.
license: Apache-2.0
compatibility: Needs the MCP server of OpenCTEM 0.38.2 or later with a pentest campaign the person belongs to, or the Atlassian MCP connector for Jira, or both. Creates drafts and tickets only after the person saw the text. No scripts, no test of any system.
metadata:
  version: "1.0.0"
  openctem-min-version: "0.38.2"
  openctem-tools: "list_campaigns get_campaign list_campaign_findings get_pentest_finding list_finding_templates campaign_report_stats list_retests search_assets draft_pentest_finding"
  openctem-changes: "draft_pentest_finding"
  openctem-optional-tools: "get_campaign get_pentest_finding list_finding_templates campaign_report_stats list_retests search_assets draft_pentest_finding"
---

# Write up what somebody found

Turn notes, a request and an answer, or a screenshot into a finding that the person who has to repair it understands and can repeat. You write; you do not test.

## Read first

1. [references/working-rules.md](references/working-rules.md): which system to use, and safety.
2. For OpenCTEM: [references/openctem-tools.md](references/openctem-tools.md) and [references/openctem.md](references/openctem.md).
3. For Jira: [references/jira-tools.md](references/jira-tools.md) and [references/jira.md](references/jira.md).

Both are connected: a finding of a pentest campaign goes to OpenCTEM. Anything else goes to Jira, because OpenCTEM has no tool here for a finding outside of a campaign. Never file it in both.

## Steps

**1. Collect** what you need, and ask for all that is missing in one message:

- What is affected: the exact system, address, version or place in the code.
- What was done, step by step, and what came back. The evidence itself, not "it worked".
- With which account or right, and from where.
- When. For a pentest: which campaign.

**2. Look for the same finding.** Same system, same weakness: do not write a second one. Say which exists, and offer to add what is new. The same weakness on another system is a new finding, or one more affected system of the same finding when one change repairs both.

**3. Write it** as in [references/good-finding.md](references/good-finding.md). Use only what the person or the evidence says. A step you did not get is a question, not a guess. Take secrets, session cookies and personal data out of requests and answers, and say that you did.

**4. Show the whole text** with severity and the reason for it. Change it until the person agrees.

**5. File it** once, as the file of the system says, and give the link. In a campaign it is a draft that another member confirms. In Jira it is a ticket in its first status.

**6. Several findings:** do steps 2 to 5 for each, and keep a list: written, filed, exists already, waits for an answer. Finished means that each has one of these.

## Sections of a pentest report

Read the campaign and its findings from OpenCTEM, as [references/openctem.md](references/openctem.md) says. The numbers come from the tool, never from counting a page. Write for a reader who decides about money and time: what an attacker could do in the end, what to repair first, what was not tested. Mark every sentence you could not support from the findings as a question to the person. The finished report is built in OpenCTEM; your text goes into it by hand.
