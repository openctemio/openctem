# Host names many machines share

- Status: Building
- Design: none (extends [asset identity resolution](../architecture/asset-identity-resolution.md))

## Problem

Asset names are unique in an organization, and a host reported under a known name lands on the asset with that name. A
machine that nobody named reports the name of its image: `localhost`, `ubuntu`, `raspberrypi`. All of them end up on one
asset, with the findings of every one.

## Requirements

- **R1** One short list of generic names in code: `localhost`, `localhost.localdomain`, `ubuntu`, `debian`, `centos`,
  `fedora`, `kali`, `raspberrypi`, `desktop`, `server`, `host`, `unknown`. The whole name is compared, without case.
  Names that say the address, such as `ip-10-0-0-5`, are not on it.
- **R2** A host with a generic name lands on the asset of that name only when both have an address that
  [identifies a machine](asset-address-identity.md) in common and no machine id differs, or when the report has no such
  address. A strong identifier still matches first.
- **R3** Otherwise the usual address match looks for the machine under another name. When there is none, the host becomes
  an asset of its own, named by the generic name and its lowest address: `localhost#10.0.0.6`. The next report of it lands
  there again.
- **R4** Scope entries, exclusions and scans read `localhost#10.0.0.6` as the host `localhost` with its addresses. What
  excludes the name or one of the addresses excludes the asset. The name can never be sent to a scanner as a target.
- **R5** A generic name never replaces another name. A real name replaces a generic one.
- **R6** Two hosts are not proposed as duplicates because they share a generic name, and a generic name is no identifier.
- **R7** An asset that already collected several machines is not split. No data is moved.

## Acceptance scenarios

| # | Known | Reported | Result |
|---|---|---|---|
| S1 (R2) | `localhost` at 10.0.0.5 | `localhost` at 10.0.0.5 | one asset |
| S2 (R3) | `localhost` at 10.0.0.5 | `localhost` at 10.0.0.6, twice | two assets, `localhost` and `localhost#10.0.0.6` |
| S3 (R3) | `ubuntu` at 10.0.0.5 | `ubuntu` at 2001:db8::6 | two assets |
| S4 (R3) | nothing | one report with `ubuntu` at 10.0.0.5 and `ubuntu` at 10.0.0.6 | two assets; each has its own address |
| S5 (R2) | `ubuntu` with machine id A at 10.0.0.5 | `ubuntu` with machine id B at 10.0.0.5 | two assets |
| S6 (R2) | `ubuntu` with machine id A at 10.0.0.5 | `ubuntu` with machine id A at 10.0.0.9 | one asset |
| S7 (R2) | `localhost` with only 127.0.0.1 | the same | one asset |
| S8 (R3) | `localhost` at 10.0.0.5, `db01` at 10.0.0.6 | `localhost` at 10.0.0.6 | lands on `db01`, which keeps its name |
| S9 (R5) | `localhost` and `localhost#10.0.0.6` | `db01` at 10.0.0.6 | the second is renamed `db01` |
| S10 (R3) | as S2, the second last seen 8 days ago | `localhost` at 10.0.0.6 | lands on `localhost#10.0.0.6` |
| S11 (R4) | an exclusion for the name `ubuntu` | S3 | both assets show as excluded |
| S12 (R4) | an exclusion for 10.0.0.6 | S2 | only the second is left out of scans |
| S13 (R6) | `ubuntu` with machine id A, `ubuntu` with machine id B | both again | no duplicate review |
| S14 (all) | `web01` at 10.0.0.5 | `web01` at 10.0.0.6 | one asset, as before |
| S15 (R2) | `ubuntu` with machine id A, no address | `ubuntu` with machine id B, no address | one asset, which keeps id A only |

## Permissions and isolation

No change to who may do what. Every lookup stays inside the organization. Creating an asset follows the same rules as
before: a report that may create none creates none here either, and the asset limit counts each new one.

## Data

Migration: none. The number of assets can grow, by one for each unnamed machine that shared an asset until now.

## Interface

None. The name is shown as it is stored; the generic name is also kept as a former name, so searching for it finds the asset.

## Out of scope

- A machine with a generic name whose address changes and that reports no machine id: it becomes another asset. Nothing in
  the reports tells it from a second machine.
- Services named by a generic host name (`ubuntu:22:tcp`) stay one asset.

## Tests

| Requirement | Test |
|---|---|
| R1, R6 | `pkg/domain/asset`: `TestIsGenericHostName`, `TestNormalizeIdentifier_GenericName` |
| R4 | `pkg/domain/asset`: `TestHostOf`; `pkg/validator`: `TestValidateTarget_NameWithAddress` |
| R5 | `internal/app/ingest`: `TestShouldAdoptName` |
| S1 to S11, S13 to S15 | `tests/integration`: `TestGenericHostNames` |
| Page captures of a machine with a generic name go to its own asset | `internal/app/ingest`: `TestLandedOn` |
| S11, S12 | `internal/app/scope`: `TestExclusionMatcher_NameWithAddress` |
