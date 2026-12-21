### Changed: "Is it in scope?" shows why, step by step

- The Scope page's target check is now "Is it in scope?", a drawer (a bottom sheet on a phone). Each target shows Tested, Not decided, Waiting or why it is stopped, and under it the steps a scan goes through (platform rules, out of scope, in scope, proof, and for a private target the zone it runs from) with the step that stopped it. The fixes the server offers stay on the row.
- It opens from the asset list's row menu ("Is it in scope?", for types scanners can scan), from the command palette, and from a link: `/scope?check=app.example.com`.
- The answer still comes from the scope check's dry run alone; nothing is sent to the targets.
- Docs: https://docs.openctem.io/scanning/scope/
