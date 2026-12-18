### Behaviour change: the CI gate warns by default until an organization turns enforce on

- The built-in gate policy (used when no saved policy sets the mode) now
  reports what would fail and lets the pipeline pass ("warn") for an
  organization the gate never failed under its built-in enforce mode. The
  thresholds are unchanged (new findings of high severity and above, KEV,
  live secrets), and every reason, the fail-closed ones included, is still
  reported in the verdict, the job log and the pull request feedback.
- Organizations whose pipelines already got an enforce verdict that did not
  come from their own saved organization policy keep enforce. A saved mode
  (organization, business unit or repository policy) always wins. A run
  re-judged after a decision keeps the mode it was judged with.
- The Gate tab shows the built-in mode and, under warn, says that pipelines
  are not failed yet and how to fail them.
- **Upgrade note:** no data changes. An organization with no enforce verdict
  on record from the built-in policy (new organizations, and those that
  never ran the gate step or always judged under their own saved policy)
  gets warn: pipelines that would fail now pass with "would fail". Every
  organization the built-in policy already failed or passed under enforce
  keeps enforce. To fail pipelines: Scanning > CI/CD > Gate > Set policy,
  mode "Enforce" (`POST /api/v1/ci/gate-policies` with `scope_type: tenant`,
  `mode: enforce`).
- Docs: server/docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md
