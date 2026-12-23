# Campaign types

- Status: Building
- Design: docs/architecture/campaigns.md

## Problem

The new campaign dialog offers eight Test types, and four of them do nothing
that another type does not. It also states a default ("Scope, people and the
rest use the type defaults") that is not true, sends no targets (so a campaign
made there starts with no checklists), and a copy of a red team campaign
becomes a pentest. It is solved when the dialog offers only working types, says
only what the campaign will really start with, asks what is tested, and a copy
keeps its type.

## Requirements

Delivered by the first pull request (web only, no migration):

- **R1.** The dialog offers only the types that are expected to change what the
  platform does or asks. Other keys stay valid in the API, on existing
  campaigns and in the list filter.
- **R2.** The dialog says only what is true. "Starts with" lists the checklists
  that the campaign's targets give by default, and the sharing level.
- **R3.** The dialog asks what is tested, with the organization's own list and
  labels, and sends it, so the checklists start again.
- **R4.** A campaign's type is shown on its page. A copy keeps its type and does
  not need a client name.

## Acceptance scenarios

1. **Offered types** (R1)
   - Given a person who may create both kinds
   - When the dialog opens on Test
   - Then the types are Pentest, Red team, Vulnerability assessment and Cloud
     review, and Pentest is chosen. On Fix: Fix campaign and Emergency response.
2. **Old keys still work** (R1)
   - Given an existing campaign of a type that is no longer offered, or an API
     create with that key
   - Then the list shows its name, the Type filter and the address filter find
     it, and the API accepts the key as before.
3. **Starts with** (R2)
   - Given targets are picked
   - Then the line names the same checklists that the defaults route returns for
     those targets, and the sharing level.
4. **Checklists unreadable** (R2)
   - Given the defaults cannot be read
   - Then the line leaves the checklists out and Create still works.
5. **No false sentence** (R2)
   - The sentence about type defaults is gone in English and Vietnamese.
6. **Targets bring checklists** (R3)
   - Given Pentest with the web target, when created from the dialog, then the
     campaign has that target and its default checklists.
   - Given no target, then the campaign is created with no checklist.
   - The target list is the organization's own, with its labels, also for a
     member who is not an administrator.
7. **Type on the page** (R4)
   - Given a red team campaign, then its page shows "Red team" beside the stage.
8. **Duplicate** (R4)
   - Given a red team campaign, when it is duplicated, then the copy is a red
     team campaign.
   - Given a source campaign without a client, then no client is required.

## Permissions and isolation

- Who may do it: unchanged; each kind's create route checks its own permission.
- Data scope: unchanged.
- Another organization: unchanged.
- What could be abused: nothing new; the dialog sends the same fields the
  create route already accepts.
- Audit: unchanged.

## Data

- Migration: none.
- Existing data: unchanged; no stored type is renamed or changed.
- Size: no new query beyond the defaults route the wizard already used.

## Interface

New campaign dialog, campaign page header, Duplicate. Wording in English and
Vietnamese. No setting and no API change.

## Out of scope

- Applying defaults by type on the server, organization-defined types and the
  type catalog route (later pull requests).

## Open questions

| Question | Answer |
|---|---|
| Does a red team start at TLP:RED? | Yes (agreed), in the pull request that applies type defaults on the server. Until then the dialog says TLP:AMBER, because that is what the server sets. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `campaigns-api.test.ts` offered types; `new-campaign-dialog.test.tsx` offers only working types |
| R2 | `new-campaign-dialog.test.tsx` starts-with line, unreadable checklists, no false sentence |
| R3 | `new-campaign-dialog.test.tsx` targets; `campaigns-api.test.ts` createCampaign targets; `campaign-badges.test.tsx` organization labels |
| R4 | `campaign-type-chip.test.tsx`; `campaign-type.test.ts`; `campaign-create-wizard.test.tsx` duplicate |
