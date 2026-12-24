# Which address identifies a machine

- Status: Building
- Design: none (corrects the address step of [asset identity resolution](../architecture/asset-identity-resolution.md))

## Problem

When a host is reported under a new name, we look for a known host with the same address and treat the two as one machine.
Some addresses exist on every machine or belong to nobody in particular. Two hosts that both report `127.0.0.1` therefore
became one asset that changed its name with each report. The identifier table already left loopback out; the address search
did not, and neither left out link-local or carrier addresses.

## Requirements

- **R1** One function decides whether an address identifies a machine. Everything that matches assets by address asks it:
  the identifiers of an asset, the host match, the network device match and the check for duplicates when a person adds an
  asset by its address.
- **R2** These never identify a machine, in IPv4, IPv6 and IPv4-mapped form:

  | Kind | Range |
  |---|---|
  | Loopback | `127.0.0.0/8`, `::1` |
  | Unspecified | `0.0.0.0`, `::` |
  | Link-local | `169.254.0.0/16`, `fe80::/10` |
  | Multicast and broadcast | `224.0.0.0/4`, `ff00::/8`, `255.255.255.255` |
  | Carrier NAT | `100.64.0.0/10` |

- **R3** Every other address matches as before, private ranges included.
- **R4** An address that does not identify is still stored and shown on the asset. It only stops joining.
- **R5** A host whose only addresses do not identify is an asset of its own, by its name. Reported again, it is the same asset.
- **R6** Assets that were joined before stay as they are. No data is moved.
- **R7** The limit on addresses per host (20) counts all addresses, as before.

**Container and hypervisor bridges.** `172.17.0.0/16`, `192.168.122.0/24` or `10.0.2.15` can be a real network, so a range
alone says nothing. The interface would tell (`docker0`, `virbr0`), but no report states the interface of an address today.
These addresses therefore keep matching (R3) until a report can say it or names are compared as well.

## Acceptance scenarios

Two reports from trusted sources, no machine id, different names, within 7 days, unless the table says otherwise.

| # | Reports | Result |
|---|---|---|
| S1 (R2) | both hosts report only `127.0.0.1` | two assets |
| S2 (R2) | both report `127.0.0.1` and each an address of its own | two assets |
| S3 (R2) | each has an address of its own, both have `169.254.10.20`, or both `fe80::1` | two assets |
| S4 (R2) | both report `100.64.0.5` | two assets |
| S5 (R5) | a host with only `127.0.0.1`, the same report again | one asset |
| S6 (R4) | S2, then the asset's addresses are read | both addresses are there |
| S7 (R3) | both report `10.0.0.5`, or the address of a container bridge, or `203.0.113.9` | one asset, as before |
| S8 (R3) | the second report comes 8 days later | two assets, as before |
| S9 (R3) | the machine ids differ | two assets, as before |
| S10 (R3) | two known hosts take over a floating address | two assets, as before |
| S11 (R3) | a new host reports an address two known hosts have | a third asset and a review, as before |
| S12 (R6) | a joined asset holds `127.0.0.1` and the name of the second host; the first host reports again | the joined asset keeps its data and name, the first host gets an asset of its own |
| S13 (R1) | two network devices record `169.254.1.1` | two assets |
| S14 (R1) | a person adds the address `169.254.1.1`, which a host records | the address is added, not refused as a duplicate |
| S15 (R7) | a host with 21 addresses, all but one of them loopback, shares that one with a known host | two assets, as before |

## Permissions and isolation

- No change to who may do what. Every search stays inside the organization; the function reads no data.
- A report can cause fewer joins than before, never more.

## Data

- Migration: none. Identifiers of these addresses recorded before stay in the table and are no longer looked up.
- Hosts that were joined only by such an address may appear as separate assets with their next report, and count toward the
  asset limit.

## Interface

None.

## Out of scope

- Hosts with different names and the same ordinary address, and the same private address at two sites.
- Separating assets that were joined before.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 | `pkg/domain/asset`: `TestAddressIdentifiesMachine`, `TestNormalizeIdentifier_Address` |
| R1, R7 | `internal/app/ingest`: `TestCorrelate_AddressesThatIdentifyNobody` |
| S1 to S12, S14, S15 | `tests/integration`: `TestAddressIdentity` |
| S13 | `internal/app/ingest`: `TestCorrelate_AddressesThatIdentifyNobody` |
