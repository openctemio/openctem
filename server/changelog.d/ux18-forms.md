### Fixed: dialogs say what is missing, a decided group exception counts what it did, Invite instead leads after a refusal

- The finding page's Mark fix applied and Resolve, and Change severity, keep their button pressable; a press without the note or reason says what is missing under the field and moves there.
- New pool draws its name and proxy list messages in one style (field messages use one shared look).
- Group exceptions: a decided group lists the findings it approved and how many were left out ("1", "2 left out"), not the number it was asked for. `GET /api/v1/approvals/batches` and `GET /api/v1/approvals/batches/{id}` add `approved_count`, `left_out_count` and `skipped_count`.
- Add user: after a refusal an invitation fixes (an address outside the organization, an unverified domain, an existing account), Invite instead is the primary button and Add user the secondary one; typing a new address makes Add user primary again.
- Docs: none (defect fix; the new list fields are described in the generated API reference)
