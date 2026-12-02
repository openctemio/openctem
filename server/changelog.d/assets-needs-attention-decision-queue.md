### Changed: Assets › Needs attention is one work list with the reason's rows beside it

- The reasons are one list at the start of the page and the selected reason's assets open beside it, in the
  inventory table with that reason's bulk actions, so every reason is worked through without leaving the page.
  The rows take the rest of the screen width, so a wide screen has no empty strip.
- Reasons with work come first, in a fixed order by impact (scoping decisions, then assets not scanned in 30
  days, then owner and criticality, then relationships and duplicates). Reasons at 0 fold into one "All clear"
  line instead of a card each.
- Each reason keeps its own address (`/assets/attention/no-owner`, `/assets/suggestions`, ...), so a reason can
  be linked to, reloaded and reached with Back. Below 1440 px the list is the page and a reason opens as a full
  view with Back.
- Decide monitoring and Validate primary assets lead the bulk bar with "Decide": Ours, Watch only, Ours on
  third-party infrastructure, Not ours (Assign owner and Set criticality move under More). Not ours asks first
  with the count; the assets stay listed under Attack surface › Review, Not ours, where they can be decided
  again. Decisions need `assets:write` and are refused for assets outside the reader's data scope.
- The Needs attention tab now shows how many reasons have work (it showed only the Decide monitoring count);
  the page says it in words over the list, and hovering the number says it too.
- Docs: https://docs.openctem.io/user-guide/04-discovery/#needs-attention (openctemio/docs#361)
