### Added: change many scope entries at once

- The Scope entry list has row checkboxes and the shared bulk bar: Activate, Deactivate, Move out of scope, Set highest intensity, Set end date, Add or remove tags, Export selected (CSV) and Delete. "Select all that match" takes up to 200 entries.
- Every change first says what it does to scans ("Removes 37 assets from scans"), counted over the assets the person can see.
- One request per change (`POST /api/v1/scope/targets/bulk/actions`): each entry follows the rules of a change of that one entry (approvals under Strict scan approval, the CI trust that manages it). A change that widens testing asks to confirm the person once for the batch. Results are per entry; each change is audited with a batch id.
- Entries a CI trust manages cannot be selected; they change through the trust.
- A Shared provider filter (for example "Microsoft 365 shared", "Cloudflare edge") lists the entries on a provider's shared addresses.
- The "Authorized by" column shows a CI trust's name with a comma instead of a dot separator.
- Docs: https://docs.openctem.io/scanning/scope/
