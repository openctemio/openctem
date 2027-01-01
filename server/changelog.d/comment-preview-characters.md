### Fixed: notice of a long comment written with accented letters

- A comment preview is now cut after 100 characters instead of 100 bytes.
  Before, a cut inside a letter such as "ế" left text the database refuses, so
  the assignee and the watchers got no notice of the comment.
- Docs: none (the notice works as documented)
