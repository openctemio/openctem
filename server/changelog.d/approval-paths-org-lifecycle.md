### Fixed: every approval path applies the organization's finding lifecycle

- A group exception (its request and its approval) and the sole member's own approval of a request or a
  group now decide the move with the organization's lifecycle, as a second person's approval of one
  request already did. A move the lifecycle no longer allows, or whose guard (for example a required
  permission) the person does not meet, is refused: the request stays pending, a group member stays
  undecided. Organizations without a lifecycle scheme see no change.
- Docs: server/docs/architecture/finding-lifecycles.md
