### Fixed: A CSV tags cell with commas gives several tags

The import stored `web,prod` as one tag. Tags are now separated by `;`, or by
`,` in a cell without `;`. In a cell with `;`, a comma stays part of its tag.

- Docs: server/docs/architecture/asset-schema.md
