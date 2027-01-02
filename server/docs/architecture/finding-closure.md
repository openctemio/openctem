# Finding closure: when a finding closes by itself

Design: research note "finding closure policy" (local), RFC-040 (mutual
distrust), RFC-039 (continuous retest). Code: `internal/app/ingest/coverage_autoresolve.go`,
`internal/app/ingest/coverage_targets.go`, `internal/infra/postgres/finding_coverage_autoresolve.go`.

A finding closes by itself only on proof that **the same check looked again at
the same target over a healthy path and the issue is gone**. Everything weaker
(not seen, blocked, unreachable, another tool, a partial look) is an
observation that keeps the finding open.

## Coverage of one scan command

A completed scan command is evaluated once its reports are committed
(`EvaluateCommandCoverage`):

1. **The run.** The command completed with exit code 0, its result is not cut
   short, every report completed with nothing rejected, quarantined or in error,
   and every report names the same tool, which the reporting sensors declare.
   Reports must declare `coverage_type`; an absent value is never full.
2. **Per target.** When the command result carries `target_outcomes` (one
   outcome per target), coverage is decided per target: a target is covered
   only when its outcome is `done` and no coverage gap, unreached or refused
   entry of the result names its host. A run with `coverage_type` `partial`
   is accepted on these terms; `incremental` never is. A target without an
   outcome, a gap or unreached list shorter than its total, or unreadable
   metadata makes the target (or the run) not covered. A result without
   outcomes (an older sensor) proves coverage only when it is `full` and lists
   no gap, unreached or refused target.
3. **Covered assets.** Without per-target outcomes: the assets the reports
   touched, within the command's scope (unchanged). With outcomes: the touched
   assets within the scope of the covered targets, plus the assets with open
   findings of the same tool whose last sighting came from a command aimed at
   a covered target (same target string) **and** that are that target's own
   host (never a subdomain of a domain target or an address inside a range
   target the run did not name), minus every asset whose host or address the
   result names in a gap, unreached or refused entry. A scan that found
   nothing pushes an empty, command-bound report, so such a run is evaluated
   too. Repository runs keep their own rule (the touched repository within
   the command's scope). The assets are read together; when they cannot be
   read, no asset counts as covered and the run closes nothing.
4. **Candidates.** Open, non-repository findings of the tool on those assets,
   whose last report by that tool ran the same scan profile, not
   reported by this run (its receipt decides), not from a protected source
   (pentest, manual, bug bounty, red team). Secrets are marked not observed,
   never resolved. A candidate whose last sighting ran another template
   release, or recorded none while the run reports one, is marked stale, not
   resolved.
   The run must also show that it **repeated the check that found the
   finding**, else the finding stays open (see "The same checks, the same
   place").
5. **Guard and mode.** The blinding guard holds a run that would close more
   than 100 findings and more than half of the tool's open findings on those
   assets. `INGEST_COVERAGE_AUTO_RESOLVE` decides what happens: `off`,
   `dry_run` (logged, receipt and audit only) or `enforce` (the default). With
   `enforce`, the organization's closing mode and the tier rule decide per
   finding (`closuremode.Split`, `DecideClosure`): close, propose to a person
   (Ready to close), or keep.

## The same checks, the same place

A run says nothing about a check it did not run. The platform compares the job
that last saw the finding with the job of this run
(`internal/infra/postgres/finding_same_checks.go`):

- **The same checks.** Every member of the two jobs is compared: tool
  settings (severities, tags, excluded tags, check ids), the organization's own
  templates by content, rule sources, excluded paths. Left out are only ids,
  targets, limits and pacing settings, by a fixed list, so a member added later
  keeps findings open until somebody puts it on the list. The settings the
  sensor says it applied (`effective_settings`, with the organization's and the
  sensor's layers) are compared too. So are the run's intensity and depth, the
  two members a job's `context` has that can matter; the rest of `context` names
  targets, routing and notes, and no sensor reads it. The request timeout and the
  retries may be higher than before, never lower: a run that waits less can miss a
  slow answer. Named by neither job they are the default of both; named by one only
  they cannot be compared. For a tool without a template release, the
  tool and rule versions must match.
- **The same place** (`ingestreport.RunPlaces`). Every target of the earlier
  job that could have found the finding must be covered again: scheme, host,
  port and path. A scan of `:8443` says nothing about `:443`. An address the job
  was told to leave out was not looked at. Neither was a name found through a
  range when the job left out any address of it.
- **The same scan zone, for an internal address.** An internal address
  (contract `addrscope`) in another zone is another machine, so a finding there
  closes only when both jobs ran in the same zone, or both in none. A name counts
  as internal when any address known for it is, or when none is known. A renamed
  zone is the same zone; a deleted one is not comparable any more. For a public
  address the zone does not matter. Another sensor alone never matters.
- **The same network path, for an internal address.** An internal address reached
  through a proxy pool and the same address reached directly may be two machines, so
  both jobs must have gone directly or through the same pool
  (`commands.network_path`). Which names count as internal is decided as for the
  zone. A job without a recorded path is taken as direct when the organization never
  had a proxy pool, and the timeline of a finding on an internal address then says so.
  Otherwise its path is not known.

  Known limit, for the zone and the path: a name that is public outside and internal
  inside, of which only the public address is known here, counts as public.
- A partial run counts only when its result names what it left out.

Unknown on either side counts as different. The finding keeps its status and
its "last seen" state, nothing is proposed, and its timeline says why, at most once
in 30 days for each reason: `checks_changed`, `checks_unknown`, `check_unanswered`, `check_not_sent`, `place_not_covered`,
`close_undone`, `rules_changed` or `rules_unknown`. A retest of the finding, or a scan with the
settings that found it, settles it; an automatic retest on another network path
does not ([continuous-retest.md](continuous-retest.md)). Finished reports are deleted after 30 days,
so a finding last seen longer ago than that has no job to compare
(`checks_unknown`): a scan that runs less than once a month does not close it.
Its timeline says so only when the run reported the asset; without that, nothing links the
run to the finding and it stays open silently.

**A check that got no answer.** A sensor that can tell lists, by check and host, the checks
of which not every request to the host was answered (`metadata.run_log.checks_not_run` of the
job's result). Answered means an HTTP response from the target, never an error page of the
sensor's own relay. The finding of such a check on that host stays open (`check_unanswered`);
the run's other findings are judged as usual. The cost: a check with many requests keeps its
findings open when one of them fails, and a check that always fails one request (a fixed port
that is filtered) closes nothing on that host. A host with more such checks than the list
holds becomes a coverage gap (`checks_unanswered`), which closes nothing on that host only.
When the list is still short (`checks_not_run_total` is above what it holds) or cannot be
read, the run closes nothing by absence. nuclei joins templates that send the same request
and names only the group (`cluster-<hash>`): when a group got no answer from a host, every
finding on that host whose check is not named as run stays open.

**A check that could not be sent.** An entry of the same list without hosts is a check that
could not leave the sensor, for example one of another port than a web port on a sensor that
confines its tools. Its findings stay open on every host (`check_not_sent`).

**A check without a result keeps its finding open.** A sensor that reports `net.confined@1`
sends only web checks with nuclei. A finding of its run closes only when its template is a web
one (`http/`, `headless/` or `dast/` in `findings.template_path`), or when the sensor sends the
list above and names the check among those that ran (`metadata.run_log.checks`) and not on the
list. Else another directory keeps it open as `check_not_sent`, and an unknown one, or no path
(an organization's own template), as `checks_unknown`. The names of the checks that ran count
only together with the list, which marks a sensor that tells the two apart; its version is not
looked at. A job whose sensor is not known any more counts as confined.
A sensor that is not confined and sends no list is judged as before.

**A web check in neither list was not answered.** When the sensor sends the list above, a
nuclei finding with a web template closes only if the run names its check among those that ran,
confined or not; otherwise it stays open as `checks_unknown`. Checks that nuclei joined into a
group are not named, and the list of checks that ran holds at most 5000 ids, so such findings
stay open with that note until a retest settles them.

**An undone close needs proof.** When an automatic close of a finding was undone in the last
30 days (a scan found it again, or a person reopened it), a run closes it only if it names the
check as run and not on the list of checks without an answer. A run that sends no list leaves
it open (`close_undone`), and the finding page counts how often it was seen again. There is no
counting of misses: after the 30 days the rules above apply again. A first miss closes as
before.

Repository runs and branch sweeps compare the checks the same way. Two paths
cannot: a report uploaded from CI does not carry the scanner's settings (only
its rules and version are compared), and the request headers and User-Agent the
platform adds on delivery are not stored with the job.

## A finding several tools report

Absence is a fact of one tool. A run that proves its tool no longer sees a
finding closes it only when no other tool still sees it
([spec](../specs/closing-with-several-tools.md)):

- **Who sees it.** Each tool that reported the finding has a
  [source record](finding-source-records.md). A tool sees the finding while
  its record is not marked `not_seen`. The tool that saw it last counts as
  seeing it also when it has no record: what is not known is never read as
  fixed. A tool the platform replaced under another name is one tool; the
  copies of an external sync do not count.
- **The run's own tool.** It is judged by its own last report (profile,
  pipeline, rules), also when another tool saw the finding first or last.
- **Another tool sees it.** The finding stays open, and the run's tool is
  marked `not_seen` on it, with one line in the timeline. A run held for review and a dry run mark nothing.
- **No other tool sees it.** The finding closes, or is proposed, as before.
  The order in which the tools stop does not matter.
- **A retest** re-runs the check of the tool that reported the finding first
  and speaks for that tool only. When it confirms the fix while another tool
  still sees the finding, the finding stays open and the timeline names the
  other tools (`still_seen_by`).
- **It is reported again.** The report clears the mark of its tool.

- **A tool that no longer runs** never stops counting by itself. When every
  tool that still runs on the asset no longer sees the finding, and the others
  have had no run there for 30 days, the finding goes on Ready to close with
  the tools and the date of the last run (`idle-tool-closure`, every 6
  hours). A person decides, in every closing mode; with closing off nothing is
  proposed. A run is a report or a clean run on any finding of the asset, a CI
  run of the repository with the tool, or a command of the tool for the same
  target, whatever came of it. A new run withdraws the proposal, and a finding
  a person kept open is not proposed again until it is seen again.

The rule is one place (`finding_several_tools.go`) and holds for scans, CI
runs, uploads, connector evidence, a "mitigated" row and the software matcher;
every closing statement checks it again when it writes. A record made before
the rule existed counts as seeing the finding until its tool runs clean. The
state on a branch (`finding_branch_occurrences`) is kept per branch, not per
tool: it is still decided by the tool that saw the finding last.

## Vulnerability scanners that forget hosts (Tenable.sc)

A `tenable_sc` connector scan is not judged by steps 3-4: Tenable.sc drops
hosts under license rotation and reports nothing for checks it did not run,
so absence proves nothing. Its findings close only by per-host evidence (a
completed check of the same machine, alive, logged in when the plugin needs
it, the plugin in the policy, a current feed, the port open, and the
finding not found), whether the trigger is a rescan or a "mitigated" row:
`tenable-sc-connector.md`, "Closing by evidence". The blinding guard and the
closing mode apply as above.

## Flow

Checked against the code of v0.19.1 and develop on 2026-11-05. One clean
look is enough: there is no miss counter and no grace period (except after an undone close,
above).

```mermaid
flowchart TD
  A["Command completed and its reports committed<br/>(command_handler and the v2 finalize both call<br/>EvaluateCommandCoverage)"] --> C0{"Ceiling: INGEST_COVERAGE_AUTO_RESOLVE"}
  C0 -- off --> K["Nothing closes"]
  C0 -- "dry_run or enforce" --> R{"Run eligible? exit 0, not cut short,<br/>reports complete, nothing quarantined,<br/>coverage_type full (or partial with<br/>per-target outcomes), one declared tool"}
  R -- no --> K
  R -- yes --> CA["Covered assets: the command's targets,<br/>narrowed by outcomes, minus gap hosts"]
  CA --> CD["Candidates: open, same tool and scan profile,<br/>not in this run, not pentest, manual,<br/>bug bounty or red team"]
  CD --> SEC{"Secret?"}
  SEC -- yes --> ST["Marked stale, never resolved"]
  SEC -- no --> SC{"Same checks, at the<br/>same place?"}
  SC -- "no or unknown" --> KO["Stays open, reason<br/>on the timeline"]
  SC -- yes --> DR{"Template release changed<br/>since the last sighting?"}
  DR -- yes --> ST
  DR -- no --> G{"Blinding guard: over 100<br/>and over 50 percent?"}
  G -- "yes (enforce)" --> PR["Held: every candidate proposed<br/>in Ready to close"]
  G -- "yes (dry_run)" --> LOG
  G -- no --> DRY{"dry_run?"}
  DRY -- yes --> LOG["Logged, counted, receipt and audit only"]
  DRY -- no --> MODE{"Organization closing mode<br/>and tier rule"}
  MODE -- off --> K
  MODE -- review --> PR2["Proposed in Ready to close"]
  MODE -- "auto, critical, P0 or KEV<br/>without critical_auto_close" --> PR2
  MODE -- auto --> RES["ResolveCoverageStale: resolved, closure<br/>fixed and covered_scan, timeline in the<br/>same transaction, one aggregate audit row"]
  PR2 --> DEC["POST /findings/closure/proposals/decide<br/>(findings:verify, re-verification when the organization requires it), re-checked in SQL"]
```

- A held run closes nothing. Its candidates still pass the organization's
  closing mode: under `off` nothing is proposed; otherwise every candidate the
  mode would close or propose is proposed in Ready to close
  (`coverage_autoresolve.go`).
  This holds for a scan command and for a CI run of the default branch
  (`ci_coverage.go`): the findings of a repository are listed there too, while
  those that live only on a side branch are not
  (`finding-verification-plan.md`, "Ready to close").
- A retest that confirms a fix with the organization's retest setting
  `auto_resolve` on also passes the closing mode (method `retest_verified`,
  `internal/app/retest/closing_mode.go`): `auto` resolves, `review` records a
  Ready to close proposal, `off` keeps the finding open and proposes nothing.
  A weak fix, one a block could also produce, is proposed even under `auto`
  ([continuous-retest.md](continuous-retest.md), "Weak fixes").
  Every status a retest moves writes a `finding.status_changed` audit row in
  the settle transaction (high when it closes a critical, P0 or KEV finding).
- A source's own "mitigated" state (`internal/app/ingest/source_resolve.go`,
  operator switch `INGEST_SOURCE_RESOLVE`, default `enforce`) passes the
  closing mode too (method `source_reported`): `auto` resolves, `review`
  records a Ready to close proposal, `off` keeps the finding open.
- A resolved finding that a later report sights again reopens to
  `confirmed` (to `new` if nobody had triaged it), unless it was closed as
  mitigated, a standing VEX statement says fixed, or the sighting is older
  than the close (`AutoReopenByFingerprintsBatch`). `POST
  /findings/{id}/reopen` reopens a platform close of the last 7 days.
- Every query is scoped by `tenant_id`; the closing mode is read from the
  organization that owns the command.

## What never counts as a clean look

| Outcome of a target | Why it proves nothing |
|---|---|
| `failed` unreachable, timeout, `stopped_answering` (host breaker) | the check did not run to the end against the target |
| `failed` edge blocked or challenged (gap `blocked`) | an edge answered in place of the service |
| `failed` rate limited (gap `rate_floor`) | the host pushed back; checks were skipped |
| `failed` sensor network fault (gap `proxy_unavailable`, control probe failed) | the sensor's own path failed; nothing is known about the target |
| `skipped` refused or excluded | the scanner never saw the target |
| `unfinished` | the job's time ended before the target finished |
