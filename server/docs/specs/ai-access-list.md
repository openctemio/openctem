# Who can use AI

- Status: Draft
- Design: extends the roles and groups of the [authorization model](../architecture/authorization-matrix.md); used by [the AI work queue](ai-work-queue.md) and [AI checks](ai-check-findings.md)

## What changed since the study

- The settings menu has one AI group. "Who can use AI" is its own page there, not a tab.
- What an AI wrote on a finding is read by whoever may open the finding ([results](ai-question-results.md)). This list is about using AI only.
- Which named agent a person may use belongs on the page of that agent. This list is the gate before it and never names an agent.

## Problem

An AI costs money and reads what its user may read. Today the right to ask comes with roles made for something else, so nobody can say in one place who uses AI, or take it away from one person.

## Goals

- One page answers "who can use AI here". Who is not on it cannot use AI.
- An administrator gives AI to a person or a group in under a minute, with the words and the parts of the page Members.
- An upgrade takes AI away from nobody without telling an administrator first, and drops no work.

Not here: which agent, how far an AI may act by itself, limits of money.

## Requirements

**The list**

- **R1.** A person uses AI only with an AI role: *Use AI* (ask, large work, chat, own AI application) or *Take work by itself* (also: the AI takes what is assigned to the person). The second contains the first.
  The web offers *Use AI* only while nothing takes work by itself: a role that changes nothing must not be offered. Who was given the second keeps it stored,
  can use AI as before and is shown like everybody on the list. The API still answers and accepts both.
- **R2.** The list decides for everybody, owners and administrators too. The general rule that they hold every permission does not reach it.
- **R3.** An AI role gives no right on a finding, an asset or a task. Both are asked: the list and the person's own rights, when work is given and when it runs.
  An AI role is also no membership: whoever holds nothing else may still do nothing.
- **R4.** A person or a group holds an AI role. Through several ways the highest counts, and access ends only when the last way is gone. Removing one says what stays and through which group.
- **R5.** Nobody holds an AI role until somebody gives it: a new installation, a new organization and an upgrade alike.
  This blocks by default on purpose: AI costs money and reads data, so somebody decides first.
- **R6.** Service accounts and accounts of AI agents never hold one. Work of an API key or of an automatic job counts by its responsible person:
  the owner of the key, for the key of a service account the person accountable for it, the person behind the connected application, the owner of the automation (or who started it by hand), and for automatic triage who turned it on.
  Turning automatic triage on or widening it needs AI. Whoever can use AI and saves it takes it over, with everything it holds. Whoever cannot may only narrow it or turn it off, and it goes on counting by the person before.
- **R6a.** The key of a service account works only while the person accountable for it (who created the account) is an active member of the organization and holds an AI role there,
  read on every request. Without one it is refused with `AI_ACCESS_REQUIRED`, and the answer names the person responsible, not "you". Their role opens the door only: the key
  keeps its own scopes and sees the assets of the account. Another service account or a member of another organization never counts. The list never shows a service account.

**Who changes it**

- **R7.** Owners and administrators, on the list or not, with a recent sign-in where the organization wants one, as the other AI settings. The last administrator can always add themselves, so nobody is locked out and removing the last person is allowed.
- **R8.** Who puts a person into a group with an AI role gives the AI role: the same right as R7 is needed. Switching such a group on counts too. Without it: 403, naming who can.
- **R9.** A group whose members come from the company directory can be added. The directory then decides who gets AI; the page says so before it is confirmed and in the row.
- **R10.** AI roles are changed only on this page. They stand in no role list, cannot be edited or deleted, and their right cannot be put into another role.
  Changing the other roles of a person leaves the AI role as it is.
- **R11.** Several at once: up to 1,000 people and groups in one request, all or none, checked again in the server, one audit entry for each. "Choose all" sends the search, not the rows; the server refuses when the number is no longer the one the person confirmed.

**When it goes away**

- **R12.** However it ends, nothing starts from the next request on, and in the background from the next run on. Taken off on this page: what waits for the person is taken back, unless a group still gives them AI. Ended another way (group switched off, membership over): what waits is held with the reason `no_ai_access` and goes on when AI comes back. What runs may end; its answer is kept on the finding. A large check stands still and somebody else on the list can take it over.
- **R13.** Answers, notes and history stay as they are.

**Upgrade**

- **R14.** The upgrade itself says in its output how many people in how many organizations used AI in the last 30 days, and that nobody can use AI until an administrator chooses who. It names nobody.
  Used AI also means over MCP: a connected AI application (its last use, or the day it was connected when never used), and an API key with a call over MCP in the audit log.
- **R15.** After: owners and administrators get one notice and see the same on the page, with "Choose from these people". The dialog lists them, none ticked, who used it last first.
- **R16.** Work given before the upgrade is held with `no_ai_access`, not dropped, also past the time after which waiting work ends. It goes on by itself once its person gets a role on this page, and within an hour when they get it through a group, once and not twice. Automations and automatic triage: the same, by their responsible person.
  Somebody who can use AI and asks for the same finding frees a held run at once.
- **R17.** Connections of AI applications are kept. A call without a role is refused with `AI_ACCESS_REQUIRED` and works again with the role.

**What a person sees**

- **R18.** Without a role there is no AI button anywhere. The AI pages say "You cannot use AI yet" and name at most three people who can change it. An administrator gets "Assign to me" there. The AI setup that comes with the session carries the person's own role (`your_role`), so no page asks for it again.
  The Connect tab of the outside AI apps and the page that allows an application say it too, and do not block connecting.
- **R19.** The page holds with 0, a few and 860 entries: search and filter in the server, pages of 50, choosing several. With 0 it says in one sentence that nobody can use AI yet, and after an upgrade offers the people who used it lately. The button to add somebody stands in the head of the page in every state, also while the list is read.
  It opens with the module AI triage off too, because outside AI applications need the list all the same.

## Security

| Threat | Answer |
|---|---|
| Somebody gives themselves AI through a group they manage | R8 |
| An administrator is taken for listed because administrators pass permission checks | the gate reads the role held, never the permission check (R2) |
| An entry that forgets the gate | a test walks the route list: every AI route has the gate or stands on a short list with a reason |
| A role of another organization | keys of roles and groups carry the organization; every read filters on it |
| Right taken away while an answer is written | asked again at the start, before each call and while the chat streams |
| The database cannot be read | refused, never let through |
| Leaving traces | every change in the audit log with who, whom, role and through which group |

## Acceptance

1. **Nobody:** new organization, owner asks AI: refused with `AI_ACCESS_REQUIRED`; the page says nobody can use AI yet. The owner takes "Assign to me": works.
2. **Upgrade:** one run at the model, three waiting, one automation. The run ends and its answer is there; the rest is held, also after 25 hours. The role is given: each goes on once.
3. **Removed at work:** a person with 3 waiting and 1 running loses the role: 3 taken back, 1 ends, one notice, chat refused at the next message, large check stands still and a colleague takes it over.
4. **Twice:** own role and through a group. Remove the own one: still works and the page says why. Leave the group: refused.
5. **Two groups:** one switched off: still works. The other's membership ends by its date: refused without anybody doing anything.
6. **Directory:** the directory adds a person to a listed group: can use AI. It removes them: refused.
7. **Last administrator** takes themselves off: allowed, the page still opens, "Assign to me" works.
8. **860 at once:** all changed or none; 860 audit entries; the number changed in between: refused with the new number. Time measured.
9. **Other roles change:** the roles of a listed person are replaced: AI stays. A listed person whose last other role is taken away: may do nothing, no AI either.
10. **By the side door:** a member who may manage groups adds themselves to a listed group: 403. The role editor, the role API and an import cannot give the AI right.
11. **Other organization:** its people, groups and roles: 404, and nothing of them in counts or messages.
12. **Rights still count:** on the list without the right to the finding: 404 as before. API key of a person who lost AI: refused.
13. **Sizes:** 0, 1, 6 and 860 rows; 390 and 1440 wide; keyboard; both languages.

## Data

- `roles` gets one nullable column that marks the two AI roles of an organization. They are held as today, by `user_roles` and `group_role_bindings`.
- No row of an existing role or member changes. `ai_triage:trigger` alone lets nobody use AI any more. It is still asked, next to the list, wherever findings are given to AI; roles that carry it keep it.
