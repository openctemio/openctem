### Changed: icons inside buttons no longer carry a side margin class that did nothing

- The shared Button already cancels the side margin of an icon placed directly in it, so the `me-2`, `mr-2`, `ms-2` and `ml-2` classes on those icons had no effect. They are removed; nothing changes on screen.
- Docs: none (code cleanup with no visible or behavioural change)
