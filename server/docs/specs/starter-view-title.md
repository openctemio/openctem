# The asset list names the starter view it shows

- Status: Agreed
- Design: none (the list's title row only)

## Problem

A starter view of the asset list ("Mine", "Unowned", "Crown jewels" and the
others in the Views menu) turns on one filter. The list's title row does not
name it: it reads "All assets" with "Modified", as if the person had changed
something, and on a phone an empty "Mine" reads "All assets 0". It is solved
when the title row reads the starter view's name and count ("Mine 2"; in
Vietnamese, the view's name from the assets dictionary) without "Modified"
whenever the list shows exactly that view.

## Requirements

- **R1.** When no saved view is open and the filters are exactly one starter
  view's (its own values and nothing else), the list's title is that view's
  name, and "Modified" and Reset do not show.
- **R2.** Anything added on top (another filter, a search) or a second starter
  view brings back the current title ("All assets", or the type or lens) with
  "Modified", as today.
- **R3.** Settings that are not filters do not count: sort, page, page size
  and the names-hidden setting.
- **R3a.** This holds on the plain list only. A lens or a type names the list
  ("Subdomains"), and a starter view on top of it stays a change of it, as
  today.
- **R4.** An open saved view keeps its own name, as today.
- **R5.** The Views button keeps reading "Views"; its check marks and
  accessible name are unchanged. The lens token ("Asset views: All assets")
  is the type lens and keeps its own label.
- **R6.** The same holds on a phone, including the empty state: an empty
  "Mine" reads "Mine 0".

## Scenarios

1. `owned_by=me` alone: the title reads "Mine", no "Modified".
2. `has_owner=false` alone: "Unowned", no "Modified".
3. `owned_by=me` with a search: "All assets" with "Modified".
4. `owned_by=me` and `has_owner=false`: "All assets" with "Modified".
5. `owned_by=me` with a sort and page size: "Mine", no "Modified".
5a. `lens=external_surface&owned_by=me`: the lens name with "Modified".
6. A saved view open with `owned_by=me` added: the saved view's name with
   "Modified".
7. Vietnamese: the title is the view name from the Vietnamese assets dictionary.

## Tests

| Scenario | Test |
|---|---|
| 1 to 5 | `web/src/features/assets/lib/__tests__/inventory-starter-view.test.ts` |
| 1, 2, 3, 7 | `web/e2e/specs/56-assets-inventory-search.spec.ts` (title row) |
| 6 | unchanged path (saved view first) |
