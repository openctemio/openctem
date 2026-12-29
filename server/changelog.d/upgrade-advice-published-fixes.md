### Fixed: upgrade advice called fixed too early

- A package can get a fix on several release lines. The advice could name a version between two of them, or a newer
  line below its own fix, and call the vulnerability fixed. One rule now decides it for the component page, the
  finding page and the CI gate: a version fixes a vulnerability when it is at or above every published fix, or all those
  of its own release line.
- Which answers change: the advised version can be a higher one, a finding can move from "fixed by this upgrade" to
  "still open", and one version is named where it fixes vulnerabilities of two newer lines. The CI gate names the
  same version; which findings fail a run does not change.
- The component and finding pages say that the advice comes from published fixes, not from affected version ranges.
  Operating system packages keep their advice.
- Docs: `server/docs/specs/component-upgrade-advice.md`, `server/docs/architecture/global-catalog-trust.md`
