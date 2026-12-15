### Fixed: layout checks no longer report what nobody can see

- The layout pass of the design gate and the e2e specs (`web/e2e/design/layout-checks.ts`) read
  boxes as they are drawn. The page behind an open dialog, sheet or menu and collapsed (inert)
  sidebar groups are no longer compared with the open layer; a sidebar item scrolled past the end
  of the sidebar's scroll area is no longer an overlap with the footer; text below the fold of a
  scrolling sheet body is no longer "cut off" by the sheet; the skip link parked above the screen
  is no longer cut by the shell; and an icon button whose only text is its screen-reader label no
  longer "spills" its text. Real overlaps and cuts in the same structures are still reported
  (`web/e2e/specs/75-layout-checks-detector.spec.ts`).
- Docs: none (test tooling only, no product behaviour change)
