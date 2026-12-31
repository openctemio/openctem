# Upgrade advice of a software component

- Status: Agreed
- Design: [software components](../architecture/software-components.md)

## Problem

The version list of a component names one version to upgrade to. A person reads
it as "after this upgrade the package is clean". Today the fixed versions of all
vulnerabilities are read as one list, so the advice can say "complete" while a
vulnerability has no fix, or is fixed only on another release line. The advice
must say what the version fixes and what it does not.

It answers one question: which version fixes what is open in this package. The
fix of one vulnerability is another question (`RecommendedFixVersion`, the
vulnerability page) and keeps its own label.

## Requirements

- **R1.** The advice is worked out for each open vulnerability on its own, with
  the rule the finding page and the CI gate use (`PlanPackageFix`).
- **R2.** A vulnerability counts once per package version, on however many assets.
- **R3.** Every open vulnerability is in exactly one group: fixed by the advised
  version, fixed only by another version, no known fix, fix not comparable, only
  older fixes known. The groups add up to the number of open vulnerabilities.
- **R4.** `complete` is true only when the advised version fixes all of them.
- **R5.** When a higher version fixes more, it is named with the number it fixes.
  Otherwise the page says how many are fixed only in another version. Every
  group above zero has its line.
- **R6.** With nothing open there is no advice. With nothing to advise the version
  is empty and the groups say why.
- **R7.** Counted are open findings of type vulnerability that are not held for
  checking, not only on a side branch and not on an out-of-scope asset.
- **R8.** Only findings the caller may see change the advice.

## Acceptance scenarios

1. **Fixes only a part** (R1, R3, R4, R5)
   - Given version 2.14.1 with three open vulnerabilities: one fixed in 2.17.1,
     one fixed in 3.0.0, one without a fix
   - Then the advice is 2.17.1, fixes 1 of 3, not complete; 3.0.0 fixes 2 of 3;
     1 has no known fix
2. **Fixes all** (R1, R4)
   - Given three vulnerabilities fixed in 2.15.0, 2.16.0 and 2.17.1
   - Then the advice is 2.17.1 and it is complete
3. **Two assets, one vulnerability** (R2): it counts once
4. **Two newer lines** (R3, R5): installed 1.2.0, one fixed in 2.0.1, one in
   3.0.0. The advice is 3.0.0, fixes 1 of 2, and 1 is fixed only in another version
5. **Nothing usable** (R3, R6): an installed version that cannot be ordered, a fix
   given as text, or only older fixes give no version and the right group
6. **Does not count** (R7): a closed finding, a license finding, a held
   finding, a finding on an out-of-scope asset
7. **Not visible** (R8): another organization's finding, a finding on an asset
   outside the caller's scope, and a finding the caller may not open change nothing

## Permissions and isolation

- Who may do it: whoever may read components today; no new route or permission.
- Data scope: package links and findings of in-scope assets only.
- Another organization: its findings on the same shared package are never read;
  every read names the organization.
- What could be abused, and what stops it: a number or a version could hint at a
  finding the caller may not open. The caller's visibility rule for findings is
  part of the statement and fails closed.
- Audit: none (a read).

## Data

- Migration: none.
- Existing data: unchanged.
- Size: one more statement per component page. It reads the package's findings and
  links once each, also right after a large import when the database has no
  statistics (`TestComponentVersions_RowsRead`).
- Access of a member: looked up link by link in the member's access rows, so the
  time grows with the links of the package, not with links times access rows.
  The lookup is a second form of the data scope rule and admits the same assets
  (`TestScopeProbe_SameAssetsAsTheScopeRule_DB`).

## Interface

`GET /api/v1/components/{id}/versions`, `upgrade` of each version. Kept:
`version`, `breaking`, `complete`. Added: `open`, `fixes`, `other_version`,
`no_known_fix`, `not_comparable`, `only_older`, `complete_version`,
`complete_breaking`, `complete_fixes`. `version` can now be empty.

Wording: "fixes all 3 open vulnerabilities", "fixes 1 of 3 open
vulnerabilities", "3.0.0 fixes 2 of 3", "2 are fixed only in another version",
"1 has no known fix", "Fix published,
version cannot be compared", "Known fixes are all older than the installed
version".

## Out of scope

- Which direct dependency to raise for a transitive package.
- The counts of the component list and its other tabs.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R5, R6 | `pkg/domain/vulnerability` `TestAdvisePackageFix` |
| R2, R6, R7, R8 | `internal/infra/postgres` `TestListVersions_UpgradeAdvice` |
| R3, R5 on the page, wording | `web/src/features/components/components/__tests__/upgrade-advice.test.tsx` |
