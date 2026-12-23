# Jira projects of the connection being edited

- Status: Building
- Design: none

## Problem

An organization can connect several Jira sites. The settings dialogs always
offer the projects of the first connected site, so an administrator who edits
the second one picks a project that may not exist there. It is solved when
every settings dialog offers the projects of the connection it edits.

## Requirements

- **R1.** The API lists the projects of one named Jira connection.
- **R2.** The Configure dialog and the New mapping dialog offer the projects of
  the connection they are about, and no other connection's.
- **R3.** When the projects cannot be listed, the project key can still be typed.

## Acceptance scenarios

1. **Two sites** (R1)
   - Given connections A and B in one organization, A being the default
   - When the projects of B are asked for
   - Then B's projects come back and A's site is not asked
2. **Not this organization's connection** (R1)
   - Given a connection of another organization, an unknown id, a malformed id
     or a connection that is not connected
   - When its projects are asked for
   - Then the answer is 404 in every case, and no site is asked
3. **Jira does not answer** (R1)
   - Given Jira refuses or fails the request
   - When the projects are asked for
   - Then the answer is 502 without Jira's own text
4. **Configure the second site** (R2)
   - Given Configure is opened on B
   - Then the list holds B's projects
5. **Change the site of a new mapping** (R2)
   - Given the New mapping dialog with A chosen
   - When the person chooses B
   - Then B's projects are read and the chosen project is cleared
6. **No list** (R3)
   - Given the list cannot be read
   - Then the project field accepts a typed key

## Permissions and isolation

- Who may do it: `integrations:read`, as for the list of the default site and
  for issue types.
- Data scope: none, projects are settings of a connection.
- Another organization: 404. The organization comes from the session, and the
  connection is loaded by organization and id.
- What could be abused, and what stops it: a connection id of another
  organization would reveal its project names; it is never resolved, and the
  answer does not say whether the id exists. The site address and the
  credentials come from the stored connection only.
- Audit: none, it is a read.

## Data

- Migration: none.
- Size: at most the pages the Jira client already limits itself to.

## Interface

`GET /api/v1/integrations/{id}/jira/projects` answers
`{"projects": [{"id", "key", "name"}]}`, the same shape as
`GET /api/v1/integrations/jira/projects`, which stays: it lists the default
connection's projects for a caller that names none.

## Out of scope

- The Create ticket dialog on a finding: it gets its own answer for people
  without `integrations:read`.

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/infra/http/routes` `TestJiraProjects_OfOneConnection`, `TestJiraProjects_TrackerFailure` |
| R1 | `internal/infra/jira` `TestResolveByID_NamedIntegrationOnly` |
| R2, R3 | `web/src/features/ticket-mapping/__tests__/create-mapping-projects.test.tsx`, `web/src/features/integrations/api/__tests__/jira-projects-api.test.tsx`, `web/src/app/(dashboard)/settings/integrations/ticketing/__tests__/configure-projects.test.tsx` |
