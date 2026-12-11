### Fixed: a scan that picked its scan zone is checked inside that zone, and scan windows never stop a scan from being saved

- A target that several sites' scan zones hold (the same private range at two sites) is no longer refused as ambiguous once the scan has picked its zone: the scope check (`scan_zone_id` in `POST /scope/check`) and the claim-time re-check of the scan's jobs route the target inside the picked zone, as the trigger does. Before, a run on such a target failed after queueing with a false "the scope changed" reason, and the New scan review kept asking for a zone that was already picked.
- A scan whose targets have scan windows that never open can be saved (workflow or single check): the review says so, counts those targets, and the wizard saves the scan without running it instead of disabling the button. Starting it stays refused until a policy changes.
- Docs: none (correctness fix of existing pages and endpoints)
