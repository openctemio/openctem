# A good finding

| Part | What it holds | Common mistake |
|---|---|---|
| Title | The weakness and the place: "SQL injection in the search page of the web shop" | "Critical vulnerability found" |
| What is wrong | Two to four sentences a developer of the system understands | A copied text about the class of weakness |
| Effect | What an attacker can do in the end, on this system, and what they need for it | "May lead to full compromise" without a way there |
| Steps | Numbered, each one action, with the exact address and value. Somebody else gets the same result | "Use a scanner" |
| Evidence | The request, the part of the answer that shows it, the time. Secrets and personal data taken out | The whole answer, or only a screenshot |
| Severity | The level and one sentence why | The highest level the class can have |
| Advice | What to change, where, and how to check it afterwards | "Validate all input" |

## Severity

Judge what was shown, not what might be possible. Ask: does it need a sign-in, or an action of a user? What can be read, changed or stopped? Is it reachable from the internet? A CVSS vector has to match these answers; do not name a score without the vector. If a rule of the organization says something else, use that rule.

Not shown but likely: write "not tested" and keep it out of the severity.

## Words

Short sentences, active, no blame. The text must be understood without the conversation it was written in. Use the language of the team that repairs it; keep names of parameters, headers and products as they are.
