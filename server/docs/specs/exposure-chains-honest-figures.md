# Exposure chains page: figures and texts that are true

- Status: Building
- Design: none. How paths are computed: [attack paths](../architecture/attack-paths.md)

## Problem

Without relationships the page says "No relationship data yet" and shows nothing, although assets directly on the
Internet with a critical finding are known. Two of its three figures are always equal, "Entry points" means one thing for
an administrator and another for a member, and the Vietnamese text for a known exploited finding reads as if the
asset itself had been breached.

## Requirements

- **R1** Targets directly on the Internet are listed whether or not relationships exist. Without relationships a
  note says that longer paths cannot be found yet, and how to get relationships.
- **R2** `has_relationship_data` is true only when a relationship that paths follow joins two assets in the graph, for
  every reader, on both the chains and the attack path scores.
- **R3** On the chains, `entry_points` is the number of different places where the reader's chains start, for every reader.
  A start outside the reader's data scope is counted like any other and stays hidden.
- **R4** The page shows each figure once: entry points and targets, no separate count of chains.
- **R5** With no chain, the text says that this holds for the assets the reader may see and the relationships known.
- **R6** In Vietnamese, a known exploited finding on the chains and attack path pages is described as exploited in the
  wild ("ngoài thực tế"), never as an exploited asset.

## Acceptance scenarios

1. **No relationships, one target on the Internet** (R1): the target is listed, with the note.
2. **No relationships, no target** (R1, R5): the page says relationships are missing and how to get them.
3. **Only a protection link, or a link to a deleted asset** (R2): `has_relationship_data` is false, also for a member.
4. **Internet-facing assets that lead nowhere** (R3): three of them and one chain give `entry_points` 1 for an administrator
   and for a member who sees the target.
5. **A start outside the reader's scope** (R3): counted once, without id or name.
6. **Figures on the page** (R4): entry points and targets are shown, the number of chains is not.

## Permissions and isolation

- No new route, permission or field. Organization and data scope are applied as before; the figures come from the
  chains the reader may see.
- What could be abused: a figure that reveals an asset outside the reader's scope. The number of
  starts behind a member's own chains is what they already got; the id and name stay hidden (scenario 5).
- Audit: none, reading only.

## Data

- Migration: none. Stored data unchanged. No new query; the counts are taken in passes that already run.

## Interface

- `entry_points` on `GET /attack-surface/exposure-chains` can be lower than before for an unrestricted reader.
  `GET /attack-surface/attack-paths` keeps counting every Internet-facing asset in its field of the same name.
- No setting.

## Out of scope

- The new design of the page, and the wording for known exploited findings on other pages.

## Open questions

| Question | Answer |
|---|---|
| None | |

## Tests

| Requirement | Test |
|---|---|
| R1, R4, R5 | `web/src/app/(dashboard)/(prioritization)/__tests__/attack-pages-states.test.tsx` |
| R2, R3 | `internal/app/attack/chain_figures_test.go` |
| R6 | `web/src/lib/i18n/__tests__/known-exploited-wording.test.ts` |
