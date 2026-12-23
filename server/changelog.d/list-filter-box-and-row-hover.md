### Fixed: a list's two filters sit side by side without a gap, and a hovered row has one colour

- A filter token fills the room its toolbar place keeps for it, so two filters in a row (Kind and Type on Campaigns) no longer leave an empty gap between them; the place still keeps one width, so choosing a value moves nothing. The chevron sits at the end of the box.
- A hovered, focused or selected table row shows one colour across the whole row: the pinned name cell and the rest now take the same hover and selected tokens (`--hov`, `--sel`) in light and dark. A test keeps a second hover colour from returning.
- Dashboards: the labels of a bar list (for example Tickets out of step, "Finding closed, issue open") have room for a sentence, wrap to a second line and keep the full text as their title, instead of ending in an ellipsis.
- Docs: none (presentation of existing lists; no behaviour, request or API change)
