### Fixed: the console's confirmation dialog promises only what holds

- For an action that is confirmed every time, such as a new hand-over link, the dialog says so. It no longer says that one confirmation covers the next five minutes. The check itself is unchanged.
- The refusal of such an action carries `details.every_time`.
- Docs: server/docs/architecture/platform-console.md
