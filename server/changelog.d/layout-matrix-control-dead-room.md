### Changed: layout matrix fails controls and menus with empty room

- `controlDeadRoom`, at the default desktop size (1440 px): a button or select trigger whose content uses under 55 % of its width with 24 px or more left empty, and an open menu or select list wider than 1.6 times its widest item. Labelled form fields, controls that fill their column, and lists as wide as their trigger are left out. The matrix opens the page's select and menu triggers to measure their lists.
- Docs: none (test harness only; the kind is described at the top of web/e2e/helpers/layout-matrix.ts)
