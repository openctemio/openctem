### Fixed: a dialog asks before typed text is lost

- Pressing Escape, clicking outside or using the close button of a dialog or a side panel with typed text in it now asks "Discard your changes?". Before, many of them dropped the text at once.
- Forms that already asked keep their own question. A search text in a dialog never asks, nor does text that was saved in a panel that stays open.
- Notes of a pentest checklist item: text typed while a save is running is no longer replaced by the saved text.
- Docs: web/docs/ui-style-contract.md
