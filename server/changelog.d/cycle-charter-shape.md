### Fixed: a cycle charter of the wrong shape no longer breaks the cycle page

- Creating or editing a cycle with a charter field of the wrong type is refused
  with 400 and names the field.
- A cycle stored that way before opens again: its values are shown in the
  expected shape. The stored row is not changed.
- Docs: none (bug fix, no change in behaviour for a valid charter)
