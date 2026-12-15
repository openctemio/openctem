### Fixed: actions a person may not use are off before the click, with one name per permission

- Automations: for a person who may not change automations, the row menu's "Edit in builder", "Run now" and "Duplicate" are off with the reason (Duplicate used to be offered and then refused). Findings grouped by owner: "Assign to asset owners" is off with the reason for a person who may not assign findings, instead of failing after the confirm. Control testing: "Add control test" is off with the reason for a person who may not add one, instead of refusing a filled form with "Failed to create control test"; a refusal that still arrives says what the server said.
- A control disabled for a missing permission now says the same sentence as a refusal ("You need the permission Change automations. Owners and administrators have it. Ask an owner or administrator to give it to you through a role."), in the person's language. It used to read "Required permission: Edit Automations" in English only, a second name for the same permission.
- Control testing: an empty "Add control test" form says "Give the control test a name." and "Choose a framework." under the fields instead of doing nothing visible.
- The API checks are unchanged; these controls only stop an offer that can only fail.
- Docs: none (controls follow the existing permissions; no new behaviour to document)
