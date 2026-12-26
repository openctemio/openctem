# A person through an AI, readable in a finding's history

- Status: Building
- Design: docs/architecture/via-label.md

## Problem

The server records which AI or API key made a change and for whom. The history of a finding did not show it: a status
change that an AI application made for a person read like the person's own click. Comments showed the application's name
in a grey tag, with a hint that a person had confirmed it, which is not always so. It is solved when every line of the
history says who answers for it and what did the work.

## Requirements

- **R1.** A line of the history or a comment with a label reads "Le Ha, via Claude", then one mark: *AI agent*, *AI
  application*, or *AI application, not verified* when nobody else vouches for the application.
- **R2.** The person comes first. "via" appears once at most.
- **R3.** An API key is named and has no AI mark: "Le Ha, via API key nightly-import".
- **R4.** When a person applied what an AI suggested, the line says so: "Le Ha, on a suggestion from Pentest".
- **R5.** An AI agent whose record names no person is shown as the agent, as before. As soon as a record names the
  person, the line shows the person first.
- **R6.** The folded row ("5 changes by ...") and the one-line summary on the page name the AI too, in words.
- **R7.** A change that arrives live is shown once its label is known, never as a person's own act first.
- **R8.** The application's name is text it chose itself: shown as text, with hidden characters visible.
- **R9.** *AI took part* is offered in Add filter of the findings list and applies with one click. A phone has no Add
  filter: there it is a switch in the Filters sheet.

## Permissions and organizations

Nothing changes on the server. It leaves the label out for the client of a pentest campaign, and then the console
shows none. A label of another organization cannot be read or filtered by.

## Scenarios

| # | Given, when, then | Test |
|---|---|---|
| R1, R2 | an entry labeled with a connected application: person, "via", mark | `via-line.test.tsx`, `finding-activity-via.test.tsx` |
| R1 | the application is not verified: the mark says it; verification unknown: it does not claim either | `via-line.test.tsx` |
| R3 | an API key: named, no AI mark; without an owner: the key alone | `via-line.test.tsx` |
| R4 | a suggestion a person applied | `via-line.test.tsx` |
| R5 | an AI agent without and with a person | `finding-activity-via.test.tsx` |
| R6 | a folded run and the summary | `finding-activity-via.test.tsx` |
| R7 | a live entry of a person before and after the read | `use-finding-activity-feed.test.tsx` |
| R8 | a name with markup or a text-direction character | `via-line.test.tsx` |
| R9 | pick the filter, read its chip; the switch on a phone | `filter-ui.test.tsx`, `model.test.ts`, `filters-page.test.tsx` |
| R1, R6, R9 | from the filter to the Activity panel at 1440 and 390: nothing overlaps or is cut | `79-finding-ai-contributions.spec.ts` |
| Refusal | no label in the answer: no line, no mark, also when old details carry a name | `finding-activity-via.test.tsx` |

## Out of scope

The person who started a built-in AI agent, the list of everybody who took part in a finding, and the same line on
approvals, tasks and scans. They follow.
