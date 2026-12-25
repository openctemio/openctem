# CI runs for the person who fixes

- Status: Building
- Design: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md)

## Problem

A person who fixes findings gets a failed pipeline and a link to its run, but
their role cannot open it: reading CI is one permission that also opens the
trust rules, connections and gate policies. It is solved when they see why the
pipeline of their own repository failed and nothing about how CI is set up.

## Requirements

- **R1.** `scans:ci:runs:read` opens the list of runs, one run, and the runs on a finding. Every other CI route keeps its permission.
- **R2.** Both permissions show only the repositories in the person's data scope. A run outside it, or of another organization, answers 404. With no repository in scope the list is empty, not an error.
- **R3.** The answer for the narrow permission is built from a list of allowed fields: a new field stays out until somebody adds it. Left out: trust configuration, pipeline, environment, runner and template version, the person who started the run, the reason and author of a break-glass, the gate policy, the repository file, and what was posted at the code host.
- **R4.** Findings inside a run need `findings:read`. Without it the person gets the verdict, the counts, and for each reason its kind, severity and count.
- **R5.** The migration adds the catalog entry only. No role, API key or AI connection changes.
- **R6.** The Security analyst and Remediation owner templates carry the permission in a new version.
- **R7.** Whoever holds `scans:ci:read` may give the narrow permission.
- **R8.** On the CI/CD page the person sees the runs only: no tabs, setup, break-glass or links they cannot open. An address of another tab shows the runs.

## Acceptance scenarios

1. **Own repository** (R1, R3): Given the narrow permission and a repository in scope, when its run is opened, then the answer has exactly the allowed fields.
2. **Other CI pages** (R1): Given only the narrow permission, when any other CI address is called, then 403 names the missing permission.
3. **Out of scope** (R2): Given a run of a repository outside the scope, or of another organization, when it is opened, then 404.
4. **No findings permission** (R4): Given no `findings:read`, when a run is opened, then no title, file, rule, package or finding link is in the answer.
5. **Upgrade** (R5): Given a database with roles, when the migration runs, then no role holds the permission.

## Permissions and isolation

- Who may do it: `scans:ci:runs:read` or `scans:ci:read`, module Scans.
- Data scope: the repository of the run.
- Another organization: 404.
- What could be abused, and what stops it: a new CI route that opens to the narrow permission by mistake (a test places every CI route and fails on one it does not know); a new field that tells how CI is connected (allow-list, compared key by key); an administrator who cannot give the permission because built-in roles carry only the wide one (R7, one fixed pair, no wildcard).
- Audit: reading is not audited, as for runs today. Role changes are.

## Data

- Migration: one row in the permission catalog.
- Existing data: unchanged.
- Size: no new query.

## Interface

Permission "View CI Runs Only". CI/CD page as in R8. No new setting.

## Out of scope

- Splitting the rest of `scans:ci:read`.

## Tests

| Requirement | Test |
|---|---|
| R1 | `routes.TestCIRoutes_EveryRouteHasItsPlace`, `handler.TestGetFinding_ProvenanceBranchesAndRunsByPermission` |
| R2 | `handler.TestCIRunNarrow_ScopeAndEmptyList` |
| R3 | `handler.TestCIRunNarrow_OnlyAllowedFields` |
| R4 | `handler.TestCIRunNarrow_FindingsNeedTheirPermission` |
| R5 | `postgres.TestCIRunsReadPermission_NobodyGainsIt_DB`, `unit.TestPermissionCatalog` |
| R6 | `permission.TestRoleTemplates_CIRunsForTheFixer`, `permission.TestRoleTemplates_VersionPinned` |
| R7 | `permission.TestCovers`, `accesscontrol.TestMayCarry_WiderCoversNarrow` |
| R8 | `ci-cd-integration.test.tsx`, `ci-runners.test.tsx` |
