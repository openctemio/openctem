# Who uses this platform's Tenable.sc connector

- Status: Building
- Design: none (how it works: [Tenable.sc connector](../architecture/tenable-sc-connector.md))

## Problem

The connector installed with the platform reaches Tenable.sc from the
platform's own network. It was offered only while the instance had exactly one
organization, so creating a second organization stopped the connection of the
first. The platform owner must be able to say which one organization uses it.

## Requirements

- **R1.** The connector serves exactly one named organization, whatever the
  number of organizations. With no named organization it serves nobody.
- **R2.** An organization it does not serve gets the reason `not_offered`,
  identical whether nobody or another organization is named.
- **R3.** Keys leave the platform only when the setting can be read, names the
  organization of the job and the asking sensor, and that organization is
  active. A refusal is written to the log of the asking sensor's organization.
- **R4.** Only a platform owner names, changes or removes the organization,
  with a fresh second factor. Every change is audited as critical, tells the
  other platform owners and is written to each organization's own log. With
  the second approval on, naming needs another owner; removing does not.
- **R5.** The organization that loses the connector gets no key from then on:
  its connector is revoked and its open connector jobs are canceled. The next
  organization never gets the previous identity.
- **R6.** A suspended or deleted organization gets no key, and no other
  organization takes its place.
- **R7.** The upgrade keeps a running connection when the instance has exactly
  one organization. With several, nothing is named until an owner chooses. The
  upgrade reports which of the two happened.
- **R8.** The installer registers the connector for the named organization.
  With several organizations and none named it writes nothing and says where
  to choose.
- **R9.** The console's Platform sensors page shows the state of the choice to
  anyone who may read platform sensors, and offers its actions only to a
  platform owner.

## Acceptance scenarios

1. **Two organizations, one named** (R1, R2)
   - Given organizations A and B with A named
   - When each asks where its connection can run
   - Then A may use this platform and B reads `not_offered`
2. **Nobody named** (R1, R2)
   - Given two organizations and a setting that only records A as having used it
   - Then A is refused, and B's answer is the same as when A is named
3. **A second organization is created** (R1)
   - Then A's connection still gets its key
4. **Another organization's sensor** (R3)
   - When a sensor of B asks for the key of A's job
   - Then it is refused and B's log records the refusal
5. **The setting cannot be read** (R3)
   - Then no key is delivered
6. **A is changed to B** (R5)
   - Then A's waiting jobs are canceled, its connector is revoked and A gets no key
7. **Suspended and deleted** (R6)
   - Given the named organization is suspended, then reactivated, then deleted
   - Then it gets no key, then gets it, then nobody is served
8. **Who may name** (R4)
   - When an administrator who is not a platform owner, an API key, an AI
     session or an owner without a fresh second factor sends the change
   - Then the answer is 403 and nothing is stored
9. **Upgrade** (R7)
   - Given a database with one organization, several, or no connector
   - When it is upgraded, and upgraded again
   - Then only the first has a named organization and the second run changes nothing
10. **Installer** (R8)
    - Given several organizations
    - Then none named writes no token, and a named one gets the token

## Permissions and isolation

- Who may do it: reading needs `platform.sensors.read`; changing needs the
  platform owner permission `platform.settings.network` and a fresh step-up.
- Another organization: `not_offered`, which says nothing about who is served.
- What could be abused, and what stops it: a person pointing an organization's
  keys at the platform's network (only an owner names, with a second factor);
  a previous organization's identity reused by the next (revoked, and a new
  enrollment); host access used to pick an organization (the installer script
  reads the choice and takes none).
- Audit: `platform.tenable_connector_changed` (critical) and an entry in each
  organization's log.

## Data

- Migration: sets the named fields on the stored setting when the instance has
  exactly one organization. One row. The API need not stop.
- Existing data: connections are unchanged. Rolling back removes the named
  fields, and the earlier one-organization rule applies again.
- Size: one setting row.

## Interface

- `GET /api/v1/admin/settings/tenable-connector`: the named organization, the
  previous one, the state, the number of connections on this platform, the
  version.
- `PUT` on the same path: `{"organization_id": "..." | null, "version": n}`.
  A stale version answers 409.
- States: `not_installed`, `not_chosen`, `previously_used`,
  `waiting_connector`, `running`, `lost_connection`,
  `organization_suspended`, `organization_deleted`.
- `deploy/tenable-connector.sh` gives the connector a new identity after a
  change.

## Out of scope

- More than one organization on the platform's connector.
- A proxy for the platform's connector.

## Open questions

| Question | Answer |
|---|---|
| A named organization instead of the organization count? | Yes. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `bundledconnector` `TestNamedOrganization_Only`, `TestNamedOrganization_NoneNamed` |
| R2 | `bundledconnector` `TestNamedOrganization_Only`, `TestNamedOrganization_NoneNamed` |
| R3 | `bundledconnector` `TestNamedOrganization_Unreadable`; `routes` `TestTaskSecrets_ConnectorKeyOnlyToTheDesignatedConnector` |
| R4 | `routes` `TestAdminTenableConnector_Routes_DB` and the step-up and permission inventories |
| R5 | `bundledconnector` `TestChoose_AnotherOrganization`, `TestChoose_Remove`; `routes` `TestAdminTenableConnector_Routes_DB` |
| R6 | `bundledconnector` `TestNamedOrganization_SuspendedAndDeleted` |
| R7 | `cmd/openctem-migrate` `TestTenableConnectorNamedUpgrade` |
| R2 | `routes` `TestTenableConnector_PlacementHidesTheNamedOrganization_DB` |
| R9 | `web/console` `tenable-connector-row.test.tsx` |
| R8 | `bootstrapadmin` `TestConnectorToken_NamedOrganization_DB`; `deploy/install.test.sh` |
