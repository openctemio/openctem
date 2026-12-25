# A private range in scope asks which sensor reaches it

- Status: Draft
- Design: [Scan zones](../architecture/scan-zones.md)

## Problem

Scope says what may be scanned, a scan zone says which sensor reaches it. A person who adds a private range to the scope gets
no hint of the second part, and the first scan ends in "No scan zone covers this private target". Solved when the person who
adds the range also chooses the sensor, in the same dialog.

## Requirements

- **R1.** The scope dialog shows one line, **Which sensor reaches it?**, when a value is a private address or range and no scan
  zone with a sensor holds all of it. Public addresses, names and other kinds never show it. A pasted list has one line, for
  all its private ranges without a sensor.
- **R2.** With one sensor in the organization it is preselected and visible. With several the person picks; "Choose later" is
  one of the choices. With none the line says "Add a sensor" and links there; the entry can still be saved.
- **R3.** Saving does both. The entry is saved first. If the zone part then fails, the entry stays and the dialog says what is
  still missing. Each part has its own audit entry. **Choose sensor** says "saved" only when the entry is in effect or waiting.
- **R4.** The zone part: a zone that holds the whole range but has no sensor gets the sensor. Otherwise the range joins the
  oldest zone that contains only this sensor, or a new zone with the sensor's name. No range goes to a sensor nobody chose,
  and no other zone changes. A revoked sensor stays assigned to its zone but counts as no sensor. A smaller zone inside the new range keeps its addresses, because the narrowest zone wins.
- **R5.** When the entry waits for approval, the choice waits with it. The approver sees it, and it is applied when the last
  approval puts the entry into effect, by the same rule as R4 on the zones of that moment. If a zone with a sensor holds the
  range by then, nothing is left to do. Rejecting the entry or turning it off drops the
  choice in the same transaction, so an entry that waits again later starts without one.
- **R6.** Choosing needs the right to manage scan zones. Without it the line is information: "An administrator still has to
  choose the sensor". At approval the right of the person who chose is checked again, and so is the sensor. If either is gone,
  the entry takes effect without the zone part.
- **R7.** An entry whose private range has no zone with a sensor, in effect or waiting without a choice, says "No sensor reaches this range", with **Choose
  sensor** for who may manage zones. This is computed from the zones, so it is also right for entries added through the API,
  by import or by a connector, and it disappears when somebody solves it on the scan zones page.
- **R8.** Through the API nothing happens unless the request names a sensor. Import and connectors never name one.
- **R9.** Scope and zones stay separate afterwards: removing an entry changes no zone, and a zone authorizes no scan.

## Acceptance scenarios

1. **One sensor** (R1 to R4): given one sensor and no zone, when an administrator adds 10.1.0.0/16 and saves, then the entry is
   in effect, a zone with that range and sensor exists, there are two audit entries, and a scan of 10.1.0.5 is sent to it.
2. **Several sensors** (R2): given two sensors, then none is preselected, and saving asks for a choice or "Choose later".
3. **No sensor** (R2, R7): given none, then the entry is saved and carries the hint.
4. **Another site** (R4): given sensor A in the zone 10.1.0.0/16 together with sensor B, when 10.2.0.0/16 is added for A, then A
   gets a zone of its own and B's work does not change.
5. **Zone without a sensor** (R1, R4): given an empty zone 10.0.0.0/8, when 10.1.0.0/16 is added, then the line shows and the
   sensor joins that zone. The same when the zone's only sensor is revoked.
6. **Approval** (R5): given entries need approval, when the entry is added with a sensor, then no zone changes; the approver
   sees the sensor; after the last approval the zone is there; after a rejection it is not, also when the same
   network is asked for again.
7. **Right lost** (R6): given the person who chose may no longer manage zones, when the entry is approved, then the entry is in
   effect, no zone changes, and the hint shows.
8. **Member without the right** (R6): given a person who may add scope only, then no sensor name is shown, and a request that
   names a sensor is refused before anything is saved.
9. **Another organization** (R6): given a sensor of another organization or a shared sensor, then it is refused as not found.
10. **API and import** (R7, R8): given a request without a sensor, then the answer and the zones are as today, plus the hint.
11. **A smaller site inside** (R4): given sensor B in the zone 10.1.0.0/16, when 10.0.0.0/8 is added for sensor A, then a scan
    of 10.1.0.5 still goes to B, and a scan of 10.2.0.5 goes to A.
12. **Solved while waiting** (R5): given an entry that waits with a choice, when somebody creates a zone with a sensor for the
    range first, then the approval changes no zone.

## Permissions and isolation

- Adding scope keeps its permission, step-up and approvals. The zone part needs `sensors:zones:write`, checked by the server
  when the choice is made and again when it is applied. Neither right gives the other.
- An approver who may not read sensors sees "a sensor of your organization" instead of its name.
- Only the organization's own sensors. The database also ties the sensor to the organization of the entry.
- What could be abused: sending another site's range to a sensor of one's own. This needs the zone right, which already allows
  it; the choice is audited with the person who chose, and at approval with the approver as well.
- Loopback, link-local and metadata addresses never become part of a zone, as today. Trust, the host's own consent for private
  targets and the sensor's local policy still decide each job.

## Data

- One migration: a small table `scope_sensor_choices` with the chosen sensor and who chose it, one row per entry that waits.
  Approval and rejection take the row away; deleting the entry, the sensor or the person does too. The scope table itself is
  not touched, so existing entries stay as they are and nothing is locked.
- Size: the hint reads the organization's zones once per page of entries.

## Interface

- `POST /api/v1/scope/targets` and `/bulk` take an optional `sensor_id`. The answer has `sensor`: `not_needed`, `applied`,
  `on_approval`, `missing`, `too_wide` or `failed`. Entries carry the same field, and `sensor_choice` while a choice waits.
- `POST /api/v1/scope/targets/reach` answers for up to 200 values that are about to be added which of them no sensor reaches.
  The dialog asks it; it writes nothing.
- `POST /api/v1/scope/targets/{id}/sensor` with `sensor_id` is **Choose sensor**.
- A range a zone cannot hold (wider than /8, or /32 for IPv6) shows "Split this range to choose a sensor".

## Out of scope

- Names that resolve to private addresses: which address they have is known only when a sensor looks them up.
- Adding a sensor after the scope: the first steps box and the sensor's checklist lead to a zone for it.
- Shared sensors, and the ranges of the platform's own zones.

## Open questions

| Question | Answer |
|---|---|
| none | |

## Tests

| Requirement | Test |
|---|---|
| R3 to R9 | `internal/infra/http/routes/scope_sensor_db_test.go` (`TestScopeSensor_*`, one per scenario) |
| R4 | `pkg/domain/scanzone/reach_test.go` |
| R1, R2, R6, R7 | `web/src/features/scope/components/__tests__/scope-sensor-field.test.tsx` |
