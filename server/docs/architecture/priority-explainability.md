# Priority Explainability

> "Why is this finding P0?" — a read-only breakdown of the factors and the
> decision behind a finding's priority class, so operators can audit and tune
> prioritization instead of treating it as a black box.

## Endpoint

```
GET /api/v1/findings/{id}/priority-explanation      (permission: findings:read)
```

Returns the class the finding holds and the classification the engine would
compute for it **right now**, without mutating it or emitting events. When a
person overrode the class, the decision fields report that override
(`source: "manual"`) and the engine's verdict stays visible in
`computed_class`. Response:

```jsonc
{
  "finding_id": "…",
  "priority_class": "P0",
  "reason": "In CISA KEV (known exploited) and reachable (from 1 entry points)",
  "source": "auto",              // "auto" (default classifier), "rule" (tenant rule) or "manual" (a person's override)
  "rule_name": null,             // set when source == "rule"
  "override": null,              // {"by": "<user id>", "at": "<time>"} when a person set the class
  "computed_class": "P0",        // what the engine computes now (rules and platform floors included)
  "computed_reason": "…",
  "stored_class": "P0",          // what the finding holds now ("" when never classified)
  "stored_reason": "…",
  "stale": false,                // automatic class differs from computed_class: a recompute is pending, or the finding is closed (frozen)
  "model_version": 2,            // priority model version of this build (scoring-versions.md)
  "factors": {
    "severity": "critical",
    "cve_id": "CVE-2021-44228",
    "epss_score": 0.97,
    "epss_percentile": 99.9,        // 0–100 rank (canonical scale everywhere); epss_score is the 0–1 probability
    "is_in_kev": true,
    "validated_exploitable": false, // the latest validation re-check reproduced the finding
    "feed_exploitation": "poc",     // the feed's value for the CVE (none, poc, active), absent when none
    "feed_exploitation_source": "cisa_ssvc",
    "is_reachable": false,
    "is_internet_accessible": true,
    "is_network_accessible": false,
    "on_open_threat_path": true,
    "reachable_from_count": 1,      // 1 means at least one
    "internet_reach": {             // the answer to give a person
      "state": "reachable",         // reachable, not_reachable, unknown
      "reasons": ["asset_public"],  // asset_public, asset_reached, scanner, entry_point, asset_private, asset_isolated
                                    // "entry_points": a number, only when they were counted (2 or more)
    },
    "asset_criticality": "high",
    "asset_exposure": "public",
    "asset_is_crown_jewel": true,
    "asset_unowned": false,
    "is_protected": false,
    "control_reduction_pct": 0,
    "cia_impact_score": 5,          // 0–5 MAX leg from the asset's CIA register
    "cia_impact_detail": "confidentiality=high",
    "reachable": true,              // derived: is_reachable || is_internet_accessible || on_open_threat_path
    "critical_asset": true          // derived: criticality in {critical, high}
  },
  "score_breakdown": {              // transparent CTEM composite (explains, does not decide)
    "impact": 5,                    // 0–5
    "likelihood": 5,                // 0–5 (KEV + EPSS)
    "exposure": 4,                  // 0–5 (internet/threat-path reachability)
    "control_reduction": 0,         // 0–0.5 (validated compensating controls)
    "score": 14                     // (impact + likelihood + exposure) × (1 − control_reduction), 0–15
  }
}
```

## Flow

Verified against `develop` (2026-11-05). The live path (`ClassifyFinding`, batch
`EnrichAndClassifyBatch`) and `ExplainFinding` share the steps up to the attribution cap; the
version-match caps run only in the matcher and the reclassifier.

```mermaid
flowchart TD
  IN["finding + asset (tenant-scoped loads)"] --> MO{"PriorityClassOverride?"}
  MO -- yes --> KEEP["live path: unchanged<br/>explain: source manual, computed_class shown"]
  MO -- no --> CTX["buildPriorityContext: severity, EPSS, KEV, reachableSet,<br/>threatenedSet, EffectiveCriticality, crown jewel,<br/>AttributionUnconfirmed, applyControlProtection"]
  CTX --> RU{"ruleRepo.ListActiveByTenant(tenant):<br/>first rule.Matches(pctx)"}
  RU -- match --> RC["ruleClassification: ApplyExploitationFloor,<br/>ApplyOwnershipFloor, ApplyAttributionCap"]
  RU -- none --> INF{"informational and no<br/>exploitation evidence?"}
  INF -- yes --> P3["P3"]
  INF -- no --> CP["ClassifyPriority: classifyExposure cascade,<br/>applyControlReduction, applyBusinessImpactBump,<br/>ApplyExploitationFloor, applyOwnershipFloor,<br/>applyCIAImpactNote, ApplyAttributionCap"]
  RC --> SET["SetPriorityClassification, audit when the class moved,<br/>PriorityChangeEvent"]
  CP --> SET
  P3 --> SET
  SET --> VMC{"tool version-match?<br/>(vulnmatch.Service.enrich, reclassify.Reclassifier)"}
  VMC -- yes --> CAP["CapVersionMatchPriority: CapSharedHostingPriority (P3),<br/>CapPotentialPriority (P2 below 80 confidence, not KEV,<br/>not confirmed). Both skip a manual override"]
  VMC -- no --> DONE["stored"]
  CAP --> DONE
```

- From v0.20.0: `CapVersionMatchPriority` replaces the matcher-only `CapPotentialPriority` and also
  runs in `reclassify.Reclassifier`, so a recompute keeps the cap (in v0.19.1 a recompute could
  raise a potential match back to P0 or P1). `CapSharedHostingPriority` is new and runs after the
  exploitation floor, so a KEV version match on a provider's shared front end is stored at P3.
- `ExplainFinding` does not apply `CapVersionMatchPriority`: for a capped version match
  `computed_class` is the uncapped class and `stale` reads true although no recompute is pending.

## What it computes

`PriorityClassificationService.ExplainFinding` mirrors the live classify path
(`ClassifyFinding`) exactly — same inputs, same precedence — but is read-only:

1. Load the finding and (best-effort) its asset.
2. Build the `PriorityContext` (severity, EPSS, KEV, reachability, asset
   criticality/exposure/crown-jewel).
3. Apply compensating-control reduction (`is_protected` / `control_reduction_pct`).
   A control counts only when it is active, has a passing test, its review
   date (`expires_at`, at most 366 days ahead, 90 days when a control is created without one; an update cannot clear it) has not passed, and
   its reduction is at least 0.25. It then lowers the class by at most one
   level, never raises it, and never takes a CISA KEV finding below P1; the
   reason names the step ("lowered one level to P2 (was P1): compensating
   control, 40% reduction").
4. Evaluate tenant **override rules** first (first match wins → `source: "rule"`,
   `rule_name`); otherwise the default `ClassifyPriority` (`source: "auto"`).
   Rules are evaluated by `evaluation_order` (highest first), ties broken by
   creation time then id, so the same rule wins on every pass.
5. Apply the platform floors to the result, rule results included (below).
6. When the finding carries a manual class override, report it as the
   decision (`source: "manual"`, `override`), keeping the computed class
   beside it.

## Platform floors (priority model v2)

Some classes are platform rules, not tenant settings. They run after the
base class, compensating controls, the business-impact bump, the AI
false-positive step and every tenant rule:

- **Exploitation floor** (`vulnerability.ApplyExploitationFloor`): a finding
  with exploitation evidence (its CVE is in CISA KEV or the feed says it is
  exploited in the wild, CISA SSVC `active`, or the latest validation re-check
  reproduced it, `validation_outcome = reproducible`) is
  at least **P1**, whatever the exposure, scanner severity, controls or
  rules. The reason adds "floor applied: raised to P1 from P3, in CISA KEV
  (known exploited)". Only the attribution cap (P2 until the asset is
  confirmed as the tenant's) runs after it.
- **AI triage never changes the class**: an AI verdict reads scanner output
  an attacker can influence, so it is a suggestion for a person. A confident
  "likely false positive" on a medium or low finding becomes a pending
  false-positive request; the priority class is never lowered by it
  ([AI triage](ai-triage.md)).
- **Rules raise freely, lower only to the floors**: a rule result passes
  through the exploitation floor and the attribution cap
  (`ruleClassification`). Creating, changing or deleting a rule needs a
  re-verification when the organization requires it ([step-up re-authentication](step-up-reauth.md)).
  The rule dry run (`POST /api/v1/priority-rules/dry-run`) classifies the
  open findings the caller may see (the same data scope and pentest-campaign
  membership rules as the findings list; drafts are not open) with the real
  engine, floors included, up to 20,000 findings. Counts, distribution and
  sample cover only that set, and the run is refused when the data scope is not
  available. `open_findings` is the total in the caller's view, `capped` marks a sample, and
  `floored` counts matches a floor keeps above the rule's class. It is rate
  limited to 6 per minute per tenant.
  With `rule_id` (and `evaluation_order`) the draft is an edit of that saved
  rule: the would-be class is what all active rules give together once the draft
  replaces it, and `released` counts the findings that leave the rule and get
  another class (they are in `changed`). A rule of another organization answers
  404. The console saves an edit that would be in force only after this preview.

KEV membership no longer rewrites a finding's severity: KEV is exploitation
evidence and reaches priority through the floor, so the scanner's or an
analyst's severity stands and KEV is not counted twice. Severities raised to
critical by earlier versions are kept (forward only).

The two **derived** booleans (`reachable`, `critical_asset`) are surfaced
because they are what the P0/P1 gates actually test — exposing them makes the
"reason" line auditable rather than opaque.

## Transparent composite score (`score_breakdown`)

Alongside the class, the endpoint returns `score_breakdown` — the ctem.org
prioritization composite computed from the **same** `PriorityContext`
(`vulnerability.ComputePriorityScore`, `pkg/domain/vulnerability/priority.go`):

```
PriorityScore = (Impact + Likelihood + Exposure) × (1 − ControlReduction)
```

Impact, Likelihood and Exposure are each 0–5; ControlReduction is 0–0.5 (never
more than halves the score), so the composite lands in 0–15. It is **additive
transparency** layered on top of the authoritative `classifyBase → P0–P3`
cascade — computing the score never changes the bucket a finding lands in, and
because it is derived from the same context the number cannot drift from the
decision it explains.

## Newer factors

Beyond the classic inputs, the explanation now also surfaces:

- `cia_impact_score` / `cia_impact_detail` — the 0–5 CIA business-impact leg
  (MAX) from the asset's Scoping critical-asset register, folded into `impact`
  as an only-raise MAX.
- `on_open_threat_path` — the finding sits on an open attack/threat path.
- `is_network_accessible` — network-reachability input distinct from
  internet-facing exposure.
- `asset_unowned` — surfaced when the tenant's ownership floor is enabled.
- `attribution_unconfirmed` — the asset's attribution state (`needs_review`,
  `candidate` or `rejected`) when it caps the class (RFC-036 §6.8, decision
  T5): a finding on an asset the platform has not confirmed as the tenant's
  is held at **P2**, whatever the base class, bumps or override rules say. The
  cap runs last (`vulnerability.ApplyAttributionCap`, also applied to rule
  results) and adds "capped at P2 until ownership is confirmed (was P0; asset
  attribution: needs_review)" to the reason; the finding page shows a
  "Verify ownership" note linking to the asset. `dependency` and
  `monitor_only` (a person's decision that the name is the tenant's), confirmed
  and legacy assets (no record) are never capped. One tenant-scoped lookup per
  batch (`AttributionRepository.ActiveCheckBlocked`); a lookup error means no
  cap, never a failed classification.

- `reachability_unknown` — nothing decided reachability: the asset's exposure
  is unknown and no attack path, threat path or scanner flag says otherwise
  (typically a dependency in a repository). Unknown is not unreachable: the
  reason says "reachability unknown", never "not reachable", and exploitation
  evidence still makes the finding P1 (a KEV CVE, EPSS >= 50%, or EPSS >= 10%
  on a critical or high asset). Severity alone stays at P2 until reachability
  is known. An isolated asset is evidence of unreachability; a private or
  restricted one of internal-only reachability, and the reason names it.

- `internet_reach` — whether the finding can be reached from the internet and why
  (`vulnerability.InternetReachOf`, the rule AI prompts use too). `is_internet_accessible: false` also stands for
  "nobody said"; `internet_reach.state` keeps the two apart.

> Reachability inputs are populated from the asset's exposure level, its
> internet flag, and attack-path membership, anew on every run: the stored `is_reachable` is the
> result of the last run and is used only when the attack paths cannot be read. `reachable` follows the engine formula
> `is_reachable || is_internet_accessible || on_open_threat_path` (the
> threat-path term was added so a finding on an open path counts as reachable
> even when the asset is not directly internet-facing).

## In the console

The finding's "Why it matters" block words the reason in the reader's
language, including the note a business signal adds ("criticality raised to
critical by business unit 'Payments'"). Under the reason, a "Raised by" row
links each business source to where it is set: Crown jewel to the Crown jewels
page, the business unit to `/business-units?q=<name>` and the business service
to `/business-services?q=<name>` (both lists read `q` from the URL). Crown jewel
stands there only when the reason says it decided the class ("on crown jewel
asset"), not on every finding of a crown jewel. The row is absent when no
business signal applies. Parsing lives in
`web/src/features/findings/lib/priority-reason.ts` (`prioritySources`).

## Layering

| Layer | File |
|-------|------|
| Service | `internal/app/finding/priority_explanation.go` (`ExplainFinding`) |
| Domain logic | `pkg/domain/vulnerability/priority.go` (`ClassifyPriority`) |
| Handler | `internal/infra/http/handler/vulnerability_handler.go` (`ExplainPriority`) |
| Route | `internal/infra/http/routes/exposure.go` (findings group) |

The handler depends on the service through the narrow `PriorityExplainer`
interface; when unwired the endpoint returns 404.

## Deadlines a platform fault moved

A deadline only ever moves earlier on its own, so a fault of the platform that
pulled one earlier stays in place after the fault is fixed. The `sla-correct`
command puts such deadlines back. It is run by whoever operates the
installation, on the server; no API, MCP tool or page does this.

The faults it knows are a list in the code, so adding one is a reviewed change.
The first is `version-match-cap-2026-11`: a recompute stored a version match
below the likely threshold without its P2 cap, so the deadline moved to the P1
window and stayed there (fixed in v0.20.0).

```bash
sla-correct -bug version-match-cap-2026-11                  # dry run, changes nothing
sla-correct -bug version-match-cap-2026-11 -apply -undo /path/undo.csv -expect <N>
sla-correct -bug version-match-cap-2026-11 -revert /path/undo.csv [-apply]
```

Add `-tenant <id>` to work on one organization. Inside the API container the
database settings are already in the environment.

Rules:

- The new date is the one the finding's history recorded before the fault,
  never a date counted from today. A deadline that was already late by that
  date stays late.
- A finding is left alone, and counted by reason, when anything since could
  have justified the shorter date or moved it again: its priority class
  changed, it is known exploited, confirmed or pinned by a person, its
  deadline changed, or it was shortened more than once.
- The dry run opens a read-only connection and prints counts per organization
  only. `-apply` refuses to run without a new undo file (mode 0600) and the
  number of findings the dry run counted.
- `-revert` puts a date back only while it is still the one the run wrote. It
  adds to the history and deletes nothing. On an open finding the database also
  records the shorter date as a tightened deadline.
- Each finding's history gets an entry with both dates, each organization an
  audit entry, and its owners and administrators one notice. "Why this date"
  and the MCP `get_finding` tool (`sla_correction`) say so while the corrected
  date is still the deadline.
