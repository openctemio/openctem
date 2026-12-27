### Fixed: a finding's answer carries every detail it has

- The compliance, smart contract and misconfiguration fields of a finding are sent whenever they have a value. A finding with a contract address but no chain, a resource but no policy id, or a control but no framework lost all fields of that group in the answer.
- An unset field stays left out. The title, the CSV export and the tools for outside AI apps answer as before.
- Docs: none (fields of an existing answer, listed in the API reference)
