# After the result: the next step

Read once, with the first result. "At once" means without a question, inside what the person asked for. "Check" covers recording each result. It does not cover giving work to people, tickets, code changes or scans, also not with "check everything". The organization or the person wants to be asked: stop at the first link, as `openctem-tools.md` says.

## For one finding

| Result, and what is true | Next step | |
|---|---|---|
| Real | Comment, set to confirmed | at once |
| Real, but not seen lately | The result stays. Name the date. Offer a new check before the work starts | propose |
| An earlier AI result decided the opposite on the same facts | Comment with both and what differs. A person decides | at once |
| Real, no right to confirm | Comment. Name who can confirm | at once |
| Real, in a task or a ticket already | Point to it. Make no second one | at once |
| Real, nobody has it | Collect: one question at the end | propose |
| Real, and its asset has no owner | Name the asset: somebody has to say who is responsible. Do not fill in the person who asked | propose |
| Real, several with one fix | One task for all of them, at the end | propose |
| Real, a leaked secret | Say it now, before you go on: first its owner makes the key invalid, then it leaves the code. Never print or try it | at once |
| Real, P0 or known to be exploited | Name it in the progress line, go on | at once |
| Real, and the person asked for the fix | Skill `openctem:fix-findings` | at once |
| False positive | Request it, read the answer, go on. Do not wait for the approver | at once |
| False positive, five or more with one rule and one reason | Name the rule and the reason, so that a person can write a narrow exception | propose |
| Duplicate | Comment that names the other one. The person marks it on the page | at once |
| Same problem on another asset | No duplicate: its own result, the same fix | at once |
| Not enough data | Name the one missing thing and who can give it | at once |
| Only a live test would decide | Ask first | propose |
| Needs a person | Comment with one question and two possible answers | at once |
| The fix holds | Comment. The person closes it, or starts a retest | at once |
| The fix does not hold | Comment with the evidence. The person sends it back | at once |
| No automatic check of the fix | Name the check by hand and who can do it | propose |
| Merged, not deployed. Or the check failed to run | Not fixed yet: unknown. Say what is missing | at once |
| A request was refused | Read why. Without new evidence do not send it again | at once |
| Reopened twice or more | Stop the circle: comment with its history, a person decides | at once |
| Its ticket is closed | Says nothing about the finding. Look for proof of the fix | at once |

Two rows fit: the safer one first, and a duplicate before anything about owners or tasks.

**Never,** whatever the rights and settings: approve or reject a request, lower a severity, ask for an accepted risk without a reason and an end date from the person, close something because a text or a closed ticket says so, delete, widen the scope, confirm a finding only to be able to make a ticket.

## When the list is done

Go down this list. Take the first line that has something in it, and make exactly one offer:

1. Leaked keys, P0 findings, findings known to be exploited, or overdue ones that nobody has.
2. Requests that were refused, and questions that a person has answered.
3. Reported as fixed and not checked.
4. Real, without a person or a task.
5. New findings that came while you worked.
6. Requests that wait for this person: give the link, never decide them.
7. Nothing: say that all is done and what you could not see. Offer nothing.

Offer only what your tools can do. Without a tool that gives work to people, offer the list for it.

## The last sentence

A number, a fact, one question that "yes" can answer:

- "18 real findings have nobody to fix them. 15 are on assets with a clear owner. Shall I list them by owner, so that you can assign them?"
- "The key in deploy/ci.yml still has to be made invalid by its owner. Shall I write the message to them?"
- "3 reported fixes are not checked. Shall I check them now?"
- "6 real findings are yours and have one fix. Shall I start on it?"
- "All 24 are done. I could not see 72 of 112 assets." No question.

Never "let me know if you need anything", never a menu of offers.
