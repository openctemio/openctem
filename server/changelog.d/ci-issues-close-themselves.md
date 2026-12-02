### Changed: bot issues close themselves once the problem is gone

- CI: the issue a red full e2e run opens (`e2e-regression`, `e2e-regression-next`) is closed by the next full run on that branch that passes, with its run link. A "Merge vX.Y.Z back into develop (conflicts)" issue is closed by the new Back-merge Issues workflow once develop contains the tag. Before, both stayed open after the fix and piled up. No product change.
- Docs: server/docs/development/ci-cd.md
