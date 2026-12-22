### Fixed: the pre-push lint no longer blames a branch for code that landed after it

- `make precheck` and the pre-push hook ran the new-code lint against the base branch's tip. A pushed branch that is behind but merges cleanly is checked as it is, so lines the base changed since counted as the branch's new code. The lint now compares with the branch's merge base, as CI does with the test merge's own base.
- Docs: none (contributor tooling only; `server/docs/development/ci-cd.md` is updated)
