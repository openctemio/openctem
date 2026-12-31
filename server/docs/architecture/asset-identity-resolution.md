# Asset Identity Resolution & Deduplication

> **Status**: Production-ready | **Origin**: RFC-001 (completed 2026-04-15); identity model RFC-028 (2026-10-01)

## Overview

Multi-layer deduplication system that ensures the same real-world entity maps to a single asset regardless of how different sources name it.

**Problem solved**: one source sends `192.0.2.10`, another sends `web-server-01`, a third sends `web-server-01.corp` — all for the same host. Without identity resolution, these create 3 separate assets with fragmented findings and incorrect risk scores.

## Architecture

Checked against the code of v0.19.1 and develop on 2026-11-05
(`internal/app/ingest/processor_assets.go`, `internal/app/ingest/identity.go`).
The earlier text diagram here left out `directory_object_id` and the
network-device step, and did not say that the exact-name step matches across
types.

```mermaid
flowchart TD
  IN["Incoming asset (sensor v2 result, import, connector)<br/>AssetProcessor.processBatch, tenant from the stored report"] --> N["Type mapped, name normalized,<br/>junk host names dropped, exclusions applied"]
  N --> S1{"1. Strong identifier held by an asset?<br/>host_id, cloud_id, bios_uuid, serial_number,<br/>directory_object_id, mac, scm_repo_id"}
  S1 -- "yes, not vetoed" --> M["Merge into that asset"]
  S1 -- "other holders or the name<br/>held by another asset" --> RV1["identifier_conflict review"]
  S1 -- none --> S2{"2. Network device named by an address<br/>that an ip_address asset holds?"}
  S2 -- yes --> M
  S2 -- no --> S3{"3. Exact name held?<br/>(tenant, name), any type"}
  S3 -- yes --> M
  S3 -- no --> S4{"4. Hostname or FQDN seen on exactly<br/>one asset of the family in 7 days?"}
  S4 -- yes --> M
  S4 -- no --> S5{"5. Correlators: host IP seen on one asset<br/>(at most 20 IPs, 7 days), device,<br/>repository, external id, certificate"}
  S5 -- "one asset" --> M
  S5 -- "several share the IP" --> RV2["shared_ip review"]
  S5 -- none --> NEW["New asset"]
  M --> MA{"May the report change this asset?"}
  MA -- yes --> UP["UpsertBatch: properties by freshness,<br/>last_seen GREATEST, stale back to active,<br/>owner and exposure fill gaps only"]
  MA -- no --> LS["Only last seen, while active"]
  NEW --> UP
  UP --> ID["Identifiers recorded, renames in state history"]
```

The trust window (7 days) and the IP limit (20) can be changed per
organization (`tenant/settings.go`). Two report assets with the same name in
one batch, and a concurrent create that lost the race, are remapped to the
stored id.

Nothing in this path merges two existing assets. Conflicts go to the dedup
review queue for an operator. Design and decisions: `docs/rfcs/RFC-028-asset-identity-model.md`.

## Identifiers

Table `asset_identifiers` (tenant_id, asset_id, kind, value, source,
first_seen, last_seen). Strong kinds are unique per tenant; FQDN, hostname and
IP are not.

| Kind | Strong | Vetoes a match | Read from |
|---|---|---|---|
| `host_id` | yes | yes | CTIS `identifiers.machine_id`; properties `host_id`, `machine_id`, `sensor_host_id`, `machine_guid` |
| `cloud_id` | yes | yes | `identifiers.cloud_resource_id`; `technical.cloud.arn`/`resource_id`; properties `cloud_resource_id`, `instance_id`, `cloud_instance_id`, `vm_id`, `arn` |
| `bios_uuid` | yes | yes | `identifiers.bios_uuid`; properties `bios_uuid`, `system_uuid`, `smbios_uuid` |
| `serial_number` | yes | yes | `identifiers.serial_number`; properties `serial_number`, `hardware_serial` |
| `directory_object_id` | yes | yes | properties `ad_object_guid` (the directory collector), `object_guid`, `directory_object_id`: the Active Directory objectGUID of a computer, stored as lower-case 8-4-4-4-12 hex (migration 002083) |
| `mac` | yes | no (hosts have several) | `identifiers.mac_addresses`; properties `mac_address` (the Nessus parser), `mac_addresses`, `mac` |
| `scm_repo_id` | yes | yes | `identifiers.scm_repo_id`; properties `scm_repo_id`, `repo_id`, `repository_id`, `project_id`; `asset_repositories.repo_id` |
| `fqdn`, `hostname` | no | — | asset name; properties `hostname`, `fqdn`, `netbios_name` |
| `ip` | no | — | every IP shape listed under Renames, plus an IP `value`; only addresses that identify a machine (see Safeguards) |

Hardware kinds are read only for host, ip_address, network and endpoint
assets. Domains, subdomains and certificates stay keyed by name.

Normalization (`pkg/domain/asset/identifier.go`) drops values that do not
identify one machine: multicast, locally administered and all-zero MACs, the
shared MACs of VRRP/HSRP/GLBP and of common VPN and dial-up adapters, and
vendor placeholder UUIDs and serials, and a directory object id that is not a
GUID (or is all zeros). SCM IDs are stored as `<host>:<id>`.

**Network devices.** A network asset of a device sub-type (firewall,
router, switch, load balancer, VPN gateway, wireless controller, access
point, IDS/IPS; `asset.NetworkDeviceSubTypes`) that no identifier or name
matched is matched by address to the tenant's existing network device that
is named by or records one of its addresses
(`AssetRepository.FindNetworkDevicesByIPs`). The same trust window as hosts
applies, and several matching devices are ambiguous: no match, and a dedup
review. Only devices match devices: segments (VPCs, subnets, VLANs) and
hosts or address assets with the same IP are never matched this way. A
device's recorded addresses come from its CTIS `has_address` relationships
(the receiver ignores a producer's `ip_addresses` property). Those
relationships also store each address as an `ip_address` asset, which holds
the address as its name; a device reported under that address (a log
collector naming it by IP) is still matched to the one device that records
it, before the name lookup, and lands on the address asset only when no
single device does.

**Veto.** A candidate found by a strong identifier is skipped when it holds a
different value of a single-valued kind ranked above the one that matched,
and the incoming asset carries that kind. For the name, hostname and IP steps
every single-valued strong kind counts.

**Reviews** (`asset_dedup_review.reason`):

| Reason | Raised by | When |
|---|---|---|
| `shared_ip` | ingest | an IP matched several assets (none of them is used) |
| `identifier_conflict` | ingest | strong identifiers point at different assets, or the incoming name belongs to another asset, or a strong identifier is held by another asset |
| `shared_identifier` | backfill | two assets carry one strong identifier |
| `renamed_host` | backfill | one scanner source reported one IP under two host names |

`evidence` holds what the assets share. A pair an operator rejected is not
raised again.

**API**: `GET /api/v1/assets/{id}/identifiers` (`assets:read`).

## Backfill

The `asset-identity-backfill` controller (start, then hourly) derives
identifiers for every tenant not yet done at the current version
(`asset_identity_backfill`), with the same extraction ingest uses, the
repository ID, and former names (`properties.aliases`, recorded with the
asset's creation time so they are not recent evidence). It queues
`shared_identifier` and `renamed_host` reviews and never merges. Bump
`ingest.IdentityBackfillVersion` to run it again for every tenant.

## Layer 1: Name Normalization

Applied in `NewAsset()` constructor — single chokepoint, every entry point covered.

| Asset Type | Rule | Example |
|---|---|---|
| domain, subdomain | percent-decode (at most twice), strip scheme/port/path, lowercase, trim what cannot start or end a host name (a wildcard `*.` and a `_` label stay) | `%2Fwww.Example.COM.` → `www.example.com` |
| ip_address | `net.ParseIP` canonical, strip brackets/port/CIDR | `[2001:db8::1]:443` → `2001:db8::1` |
| host | DNS normalize or IP canonical | `Web-Server.CORP.` → `web-server.corp` |
| repository | lowercase, strip protocol/SSH/.git, preserve host | `git@GitHub.com:Org/Repo.git` → `github.com/org/repo` |
| application, website, api | URL normalize (lowercase host, strip default port, strip query) | `HTTPS://API.Example.COM:443/v1?k=v` → `https://api.example.com/v1` |
| service/open_port | `host:port:protocol` canonical | `192.0.2.10:443/tcp` → `192.0.2.10:443:tcp` |
| certificate | lowercase, normalize fingerprint | `AB:CD:EF:...` → `abcdef...` |
| database | strip protocol/credentials/query | `postgres://user:pass@db:5432/mydb?ssl=true` → `db:5432/mydb` |
| network, subnet | canonical CIDR (zero host bits) | `192.0.2.100/24` → `192.0.2.0/24` |
| storage/s3_bucket | extract bucket name from URL | `my-bucket.s3.us-east-1.amazonaws.com` → `my-bucket` |
| identity (IAM) | trim only (ARN is case-sensitive) | preserve case |

**Key files**: `pkg/domain/asset/normalize.go`, `normalize_test.go` (158 test cases)

**Discovered names** (`pkg/domain/asset/hostname.go`). Passive sources hand
back names cut out of free text and URLs. At ingest, a domain or subdomain
whose normalized name is still not a host name (`ValidHostname`: after IDNA,
two or more labels of letters, digits, `-` and `_`, 1 to 63 characters, no
label starting or ending with `-`, 253 characters at most, an optional
leading `*.`) is not created and the report records why. A name whose first
label starts with the remnant of a percent-encoded URL delimiter
(`2fwww.example.com`, from `%2Fwww.example.com` with the `%` dropped by the
source; `EncodedRemnant`) is dropped only when the name without it is in the
same report or already in the tenant's inventory; otherwise it is kept
(`3ds.example.com` is a real name).

**Names typed by hand** (`pkg/domain/asset/typed_name.go`). The create and
edit requests (`POST /assets`, `PUT /assets/{id}`: the console's Add and Edit
forms and API clients) check a name against its type before it is normalized,
and refuse it with 422 `VALIDATION_FAILED`, `details: [{field: "name",
message, reason}]`, instead of trimming it into something else:

| Type | The name must be | `reason` |
|---|---|---|
| domain, subdomain | a host name (the rule of `ValidHostname`), not an IP address | `not_a_host_name` |
| ip_address | an IPv4 or IPv6 address | `not_an_ip_address` |
| application/website, service/http, service/discovered_url | an http or https address with a host (the scheme may be left out), no credentials | `not_a_url` |
| service/open_port | `host:port` with an optional `tcp`, `udp` or `sctp` | `not_a_port` |
| network (every sub-type) | a real range when it is written as one (`10.0.0.0/33` is refused; a plain name such as `corp-lan` is fine) | `not_a_cidr` |

The cleanup the table above documents (letter case, a scheme, a port or a
path around a host name, a trailing dot, `/32`) is still accepted and
applied. Types whose name is free text (host, application, API, repository,
identity, ...) are not checked. An edit that sends the asset's stored name
back is not a rename and is never refused, so an asset a scanner reported
under an unusual name stays editable. Ingest, sensors, connectors and file
imports do not go through this check: they keep every name they are given,
under the rules of "Discovered names" above.

## Correlation (legacy identifiers)

When neither an identifier nor the name matches, the correlator checks:

| Asset Type | Correlation Method | Query |
|---|---|---|
| host, ip_address | IP addresses array, filtered by per-IP `last_seen` | `FindByIPs()` — GIN index on `properties->'ip_addresses'` |
| repository | Integration URL prefix + suffix match | `FindRepositoryByFullName()` |
| cloud_account, IAM | external_id | `FindByExternalID()` |
| certificate | fingerprint property | `FindByPropertyValue("fingerprint", ...)` |

**Safeguards**:
- **IP trust window**: an IP match counts only if that IP was seen on the asset within the last N days (configurable per tenant, default 7; per-IP `last_seen` from `asset_identifiers`, else the asset's `last_seen`). Outside the window the incoming host is not merged or renamed.
- **Addresses that identify a machine**: loopback, link-local, unspecified, multicast, broadcast and carrier NAT (`100.64.0.0/10`) addresses never match a host or a network device, and do not count as a duplicate when a person adds one. They are still stored and shown on the asset. A host with no other address is matched by name or a strong identifier. Private ranges match, those of container and hypervisor bridges too: the range alone does not tell a bridge from a real network. One function decides (`asset.AddressIdentifiesMachine`); see the [spec](../specs/asset-address-identity.md).
- **Unambiguous**: an IP that matches several assets matches none of them; they get a `shared_ip` review.
- **DoS protection**: Skip correlation if asset has > N IPs (configurable, default 20)
- **Type guard**: Only correlate same asset type (host ↔ host, address ↔ address, never host ↔ domain). A named host is never matched by IP to the `ip_address` asset of its address: the two are separate assets (the host contains the address, from a CTIS `has_address` relationship), and folding the host into the address asset dropped the host's name. An address asset and a host that share a name (a host named by its address) still meet in the exact-name step.

- **Generic names**: a host that reports the name of an image or installer (`localhost`, `ubuntu`, `raspberrypi`; the list is `asset.IsGenericHostName`) lands on the asset of that name only with an address in common and no identifier that differs. Otherwise it is matched by address, or stored as `ubuntu#10.0.0.6` (`asset.HostOf` and the scope SQL read that as the host `ubuntu`). A generic name is no identifier and never replaces another name; see the [spec](../specs/generic-host-names.md).

**Key files**: `internal/app/ingest/correlator.go`, `generic_name.go`, `correlator_test.go`

## Renames

A host matched by an identifier, a hostname or an IP takes the name the scanner reports when:

| Incoming vs current name | Renamed? |
|---|---|
| Better (IP → hostname → FQDN) | Yes |
| Different, same quality (`x` → `y`, `x.corp` → `y.corp`) | Yes, if the IP matched exactly one asset and the name is not already one of its aliases |
| Worse (FQDN → short name, hostname → IP, anything → a generic name) | No |

The alias rule keeps two sources that name one IP differently from renaming
the asset back and forth on every scan. The cost: renaming a host back to a
name it had before is not followed.

The batch upsert renames rows by id, in its own transaction, before its
`ON CONFLICT (tenant_id, name)` insert. Without that step a renamed row was
inserted under its own id with a new name, failed on `assets_pkey`, and rolled
back every asset in the report.

IP correlation reads addresses from `ip`, `ip_address` (a string or an object
with `address`), `ip_addresses`, and from the CTIS `value` when the asset is
named by hostname and its value is an IP address (the Vuls adapter does this).

A rename by IP alone can still be wrong when another machine took the IP
within the 7-day window and neither reports a strong identifier. A host that
reports one is matched on it first, and a conflicting single-valued identifier
vetoes the IP match.

Every rename writes a `renamed` row to `asset_state_history` (`field=name`,
old and new value, reason `matched by <kind>`); manual renames through the
asset API do too. A rename onto a name another asset holds is not done; it
raises an `identifier_conflict` review instead.

## Aliases

When an asset is renamed (e.g., IP → hostname via correlation), the old name is stored in `properties.aliases[]` (max 10). Search queries check aliases so users can still find assets by old names.

## Per-Tenant Configuration

Settings stored in `tenant.Settings.AssetIdentity`:

```json
{
  "asset_identity": {
    "stale_asset_days": 7,
    "max_ips_per_asset": 20
  }
}
```

`stale_asset_days` is the IP trust window. `0` (or unset) means the system
default of 7 days; a tenant can set 1-365.

**API**: `GET/PATCH /api/v1/tenants/{id}/settings/asset-identity` (admin+)

## Admin Dedup Review

When the data migration detects existing duplicates, they go into a review queue:

```
GET  /api/v1/assets/dedup/reviews              — list pending
POST /api/v1/assets/dedup/reviews/{id}/approve  — merge assets
POST /api/v1/assets/dedup/reviews/{id}/reject   — keep separate
GET  /api/v1/assets/dedup/merge-log             — audit trail (optional ?asset_id= narrows it to one asset)
```

A merge moves every row that references the merged assets to the kept asset, then deletes the merged assets. The full list is in `internal/infra/postgres/asset_merge_plan.go`:

- Plain moves: findings, exposures, suppression rules, SLA policies, scan sessions, scan runs, exposure events, runtime telemetry, attack-path nodes, threat-model threats.
- Moves that drop a merged row when the kept asset already has the same unique key: services, components, owners, business units and services, asset groups, compensating controls, sources, scan coverage, asset identifiers, and the derived `user_accessible_assets`.
- Relationships and relationship suggestions. Edges that would become loops are dropped.
- Child assets are re-parented to the kept asset, and pentest campaign asset lists are rewritten.
- Repository data: the kept asset gets a copy of the merged repository row when it has none. Branches move to it. A branch whose name the kept repository already has hands its findings, branch occurrences and components to that branch first.
- Other pending dedup reviews about a merged asset are deleted. Ingest proposes them again if the duplicates remain.
- Left alone on purpose: `asset_state_history` (immutable, removed with the merged asset), `asset_merge_log`, CTEM cycle scope snapshots and ingest report records.

`TestAssetMergeCoversEveryAssetReference` fails when a table in the schema references assets and the merge does not handle it, or when the merge names a table that no longer exists. Before this list existed, the merge skipped two tables that had been dropped (the error was swallowed), rows in 17 tables were deleted by `ON DELETE CASCADE` or orphaned by `SET NULL`, and two tables kept ids of deleted assets.

## Sensor integration

All 5 recon parsers normalize names before sending to API (defense-in-depth):
- subfinder → subdomain lowercase
- dnsx → domain lowercase
- naabu → IP canonical
- httpx → URL lowercase
- katana → URL lowercase

**Key file** (sensor repository): the recon executor

Shared normalization: the `ctis` module (sdk-go imports it)

## Database

**Migrations**: `000138_asset_identity_resolution` (merge_log, dedup_review, alias index), `000139_normalize_existing_assets` (normalize + detect duplicates), `000243_asset_identifiers` (identifiers, review reason/evidence, `renamed` history, backfill state)

**Indexes used**:
- `idx_assets_props_aliases` — GIN on `properties->'aliases'`
- `idx_assets_props_ip_addresses` — GIN on `properties->'ip_addresses'`
- `idx_assets_props_ip`, `idx_assets_props_hostname` — btree

## Edge Cases (170 documented)

See `docs/rfcs/RFC-001-appendix-edge-cases.md` for the full list covering all 16 asset types.

Key edge cases:
- **IP reuse (DHCP)**: the 7-day IP trust window prevents merging old assets with new hosts
- **NAT/shared IP**: public addresses match like private ones; several hosts behind one get a `shared_ip` review. Carrier NAT addresses never match
- **Race condition**: Accept eventual consistency, next ingest cycle catches duplicates
- **IPv4-mapped IPv6**: `::ffff:192.0.2.1` normalized to `192.0.2.1`
- **Repo platform preserved**: `github.com/org/repo` ≠ `gitlab.com/org/repo`
