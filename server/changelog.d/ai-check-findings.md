### Added: let AI check many findings, and decide them in groups

- Start a check for chosen findings or for a filter. It begins with a trial of 50 findings that you judge before you see the AI's answers; the rest starts only when you say so.
- Each answer is Real, Likely false positive or Cannot tell, with quotes from what was sent. The AI closes nothing: a person decides, in groups of findings with the same answer, under the organization's approval rules. Critical, high and known exploited findings are dismissed one by one.
- A check waits behind single requests, follows the rights of the person it runs for, has a token limit of its own, and says why when it stands still.
- The person of a check gets an e-mail when it waits for them, when the budget is used up, when the model is away for 2 hours and when it is done, if personal e-mail is on. The e-mail has counts and a link only.
- A check does not go on alone: when nobody who may run it has opened it for 3 days it stands still and says so. Its person continues it, or an administrator takes it over.
- One list shows the findings to dismiss one by one, and each check says how long it still takes, as measured.
- Before the start the estimate says by how many tokens the month's budget is short, that a platform administrator can raise it, and when the next month begins. After the trial it goes by what was measured.
- Before the start the estimate names, for each kind, the findings the AI cannot call a false positive and why: no evidence for this connection, the data level, or nothing recorded. When the AI settings change before the start, the estimate is made again.
- A finding about a hard-coded password, key or token goes to a person when its value is hidden: the AI cannot tell an example from a live one, so it is not asked. The results can be filtered to these.
- One question that always fails goes to a person after three tries, and the others go on. Only when at least half of the last questions fail is it the connection: then the check waits and goes on by itself.
- When the connection refuses (the key, the address, a sign-in page, used-up credit), the check tries it again with a small question without finding data: every 30 minutes, after a refused key every 2 hours, and every 10 minutes when nobody answers there. A slow model gets the time it needs. It then goes on by itself, and people are told once when it stops and once when it goes on.
- Findings of which no code or no output of a tool is stored are left out and counted before the start; you can have them asked all the same. One list shows every finding without an answer and why.
- For code the lines around the reported one are sent too, masked in the same way. With fewer than 5 lines the answer is never Likely false positive.
- When the name of an AI server does not resolve for a while, AI triage and AI checks wait and go on by themselves.
- The answers can be exported as CSV with their reasons, without quotes, by people who may export findings.
- Passwords, keys and tokens in lines of code go to no AI model, also with "Secret values too" on. That choice is about the title and description of a finding; names, addresses and the rest of the code still go out with real data on.
- New tables only; no stored row changes.
- Docs: server/docs/specs/ai-check-findings.md, server/docs/architecture/ai-triage.md

### Behaviour change: AI triage requests a false positive only with evidence

- With automatic requests on, a likelihood of 90 % was enough to file a request. Now the AI must also quote the evidence that shows it. Without such a quote the result stays a suggestion and says so. This costs one more question, only when a request would be filed.
- What a scanner recorded goes to the AI only when an administrator allowed it for the connection. While it is off, a web, network or cloud finding can never be a likely false positive.
- Docs: server/docs/architecture/ai-triage.md

### Added: a single AI triage ends in one of the same three answers

- The result says Real, Likely false positive or Cannot tell, with the quotes it rests on, and names what was too long to send whole.
- When the analysis leans to a false positive, the AI is asked one more question about what the scanner recorded, for the person who waits. Older results have no such answer.
- For a web, network or cloud finding the answer and its evidence are shown, and a person files the false-positive request.
- Docs: server/docs/architecture/ai-triage.md

### Added: set the monthly AI tokens of one organization

- A platform administrator can set, change and remove the limit of one organization in the console, under Limits of the organization, or through the admin API. It shows what is used and left. It holds from the next request to the AI. Without it the limit of the installation applies.
- Docs: server/docs/architecture/ai-triage.md
