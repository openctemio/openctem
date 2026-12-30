# The settings menu

What a person sees when they open the organization's settings, and what must stay true.

## Rules

1. `/settings` has no page of its own. It opens General. A person who may not open General gets the first page of the
   menu they may open, Membership at least, and never a refusal.
2. The step through `/settings` leaves nothing in the browser history: Back returns to the page before the settings.
   The query and the hash go along.
3. The menu has nine groups. One is open at a time: the group of the current page, until the person opens another.
   Pressing the open group closes it. A group shows its whole name and no number.
4. A person who may open twelve pages or fewer sees the plain list: nothing folds.
5. Every page keeps its address, permission and module. A regrouping or a new name never locks or loses a page.
6. Search in the menu looks through every group, open or not, and shows what a page is for.
7. On a phone, and beside the icon rail of a tablet, a button named "Settings menu" stands above the page and opens the
   menu.
8. A group opens and closes from the keyboard (Enter or Space) and says whether it is open (`aria-expanded`).

9. The entry at the bottom of the main sidebar is named "Settings": in the tooltip of the collapsed sidebar, in the
   phone menu, in the command search and in the breadcrumb too. Searching for "organization settings" still finds it.
   A person's own pages are never "Settings" alone: "Account settings", and "Notification settings" on the
   notifications page.
10. A group name carries one icon, on the axis of the main sidebar's icons. The pages of an open group are indented
    under the guide line of the main sidebar's sub rows, without icons. A line separates the clusters: you;
    organization, AI, people, security; findings and assets, scanning; tools and sensors,
    integrations. There is no line above the first or below the last group, nor beside a cluster the person has
    nothing of. The plain list and search results keep the page icons and have no lines.
11. In the folding menu a page is named without the noun its open group gives ("Scope" under Scanning). Its title,
    breadcrumb, browser title and search results keep the full name, and search (menu and command palette) finds both,
    and finds a renamed group by its former name. The plain list and the icon rail keep full names. No two pages of a
    group share a menu name, and every menu name fits one line.

## Tests

| Rule | Test |
| --- | --- |
| 1, 2 | `web/src/app/(dashboard)/settings/__tests__/settings-home.test.tsx`, `web/src/hooks/__tests__/use-settings-nav.test.tsx`, `web/e2e/specs/12-settings-reachability.spec.ts` |
| 3, 4, 6, 7, 8 | `web/src/components/layout/__tests__/settings-menu-folding.test.tsx` |
| 5 | `web/src/config/__tests__/settings-nav.test.ts` ("nothing left the menu") |
| 9 | `web/src/components/layout/__tests__/sidebar-footer-links.test.tsx`, `web/src/components/__tests__/command-menu.test.tsx` |
| 10 | `web/src/components/layout/__tests__/settings-menu-folding.test.tsx` ("the look of the folding menu"), `web/src/config/__tests__/settings-nav.test.ts` |
| 11 | `web/src/components/layout/__tests__/settings-menu-folding.test.tsx` ("short names"), `web/src/config/__tests__/settings-nav.test.ts` ("short menu names"), `web/src/hooks/__tests__/use-settings-nav.test.tsx`, `web/src/components/__tests__/command-menu.test.tsx` |
