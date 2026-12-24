# DNS posture on the server: Direct or through a sensor, DNSSEC, CAA and DKIM

- Status: Building
- Design: [DNS posture through a sensor](easm-dns-posture.md), whose requirements R1 to R8
  stay as agreed. This spec says how the server meets them.

## Problem

The contract, the SDK and the sensor can now collect DNS answers for the platform. The server
still asks its own resolver, with rules that read each answer as it arrives. It is solved when
the same rules read a collected answer, whichever way it was collected, and three new rules
(DNSSEC, certificate authorities, DKIM) use the answers that are already there.

## Requirements

Collecting:

- **S1.** One place asks: it takes a domain and what to ask, and returns the contract's `Output`.
  Direct runs the contract's collector over the platform's resolver. Through a sensor sends a
  lookup job. The rules never see which one it was.
- **S2.** Today's rules (dangling names, lame delegation, e-mail posture) keep their code and their
  exposures. They read the collected answers instead of a live resolver. A question that is not in
  the answer means "not known", never "no record".
- **S3.** Names are checked per domain: at most 50 names in one job, and everything that is due for the
  domain in the same job (from pull request 3 on; until then each check has its own). A set that was cut concludes nothing for the names it lacks, and those
  names stay first in line.
- **S4.** At most two (a constant) DNS jobs wait or run at once on the installation, shared fairly between the
  organizations. Without this, slow zones of one organization could make another's jobs expire.
- **S5.** The job signer signs a DNS posture lookup for one domain only: a canonical name
  that is registered at a registry. It refuses a public suffix (`co.uk`), a name below a registered domain,
  an address, a single label and an internal zone such as `corp.lan`: a shared sensor asks the resolver of
  the installation's operator. Internal names are not checked through a sensor and say so. A hosting provider's suffix (`github.io`) is a registered domain. The
  sensor also takes a name below one, which the platform does not use.
- **S6.** The e-mail check, DNSSEC, CAA and DKIM are for registrable domains, as the e-mail check is today.
  A wildcard record (`*.example.com`) is checked through a name it answers for, since a job names hosts only.

Choosing and waiting:

- **S7.** Platform settings, Outbound connections, "DNS checks": **Direct** (default, also after an
  upgrade) or **Through a sensor**. The change applies on every replica without a restart.
  It asks for the same second-factor confirmation as the other choices on that page, no stricter.
  - Through a sensor, the platform also stops asking DNS about names that a resolution scan left out (does
    the name resolve, or only through a wildcard). Those names stay "not known", as after a resolver
    error today, and nothing about them changes.
- **S8.** While the chosen way cannot answer, the monitoring card and the domain say so with one
  reason: no platform sensor is connected, the sensor is too old, the platform refuses the
  sensor's requests, the sensor has no DNS lookups
  turned on, no job signer is set up, the signer refuses the job, or the sensor did not answer in time.
  Nothing is raised or resolved, and the last results stay visible with their date.
- **S9.** A takeover match from a scan needs the name's alias. Direct asks at once, as today. Through a
  sensor, the match is kept with the finding, the name becomes due, and the next DNS check confirms
  it. Until then the finding says that it waits for the next DNS check. Receiving scan results never waits
  for a sensor.
  - A match that could not be judged for 14 days stops waiting. The finding then says "This takeover could
    not be confirmed by a DNS check", with the reason, and keeps saying it until a later check decides or
    a new match arrives. Such matches are counted. The finding never looks as if nobody had checked it.
  - A name that is not under a public domain gets that text at once, because no later check can judge it.

Judging:

- **S10. DNSSEC** (R6). `Broken` needs a resolver that validates, a DS record at the parent, and a
  question that fails with validation and is answered without it. A zone that fails both ways is
  not broken DNSSEC. A domain found broken is asked again after one hour, not after a day.
- **S11. CAA** (R7). First the facts. The certificate rule judges only a certificate that was valid from
  more than one day after we first saw the record, because an authority may use a CAA answer for
  some hours and dates certificates back.
- **S12. DKIM** (R8). 25 common selectors, and at most 50 per organization, asked once a week. A selector
  that gives the same text as a selector that cannot exist is not a key.
- **S13.** Facts about a domain (DNSSEC state, soonest signature end, authorities allowed, DKIM keys) are
  kept with the time first seen and last checked. A value that changes starts a new "first seen".
- **S14.** Nothing excluded from scope is asked directly. Lookups through the platform's resolver go on for
  an excluded name. A question to a name server is left out when the name, the server's own name or the
  address that would be dialled is excluded, and always when the exclusions cannot be read. The check
  then says "not checked, excluded from scope": it raises nothing and closes nothing.
  - Through a sensor, the job always carries the exclusions that apply, and the sensor compares the address
    it is about to dial. A sensor that does not know that field is not given the job; the field is never
    silently ignored. "Through a sensor" is not offered before this works.

## Acceptance scenarios

1. **Same rules, same result** (S1, S2): given every zone of today's tests, when it is judged live as
   today and judged from a collected answer, then outcome, severity, details and fingerprint are equal.
2. **Missing answer** (S2): given an answer without the MX question, then the e-mail check concludes
   nothing and an open exposure stays open.
3. **Large and small** (S3): given a domain with 120 names, then three jobs are sent, and names of another
   domain are never in them. Given a job cut after 30 names, then 30 names have a result.
4. **Fairness** (S4): given one organization with 200 slow domains and another with one domain, then
   the second one is checked within four job lengths.
5. **Signer** (S5): `example.com` and `github.io` are signed. `mail.example.com`, `co.uk`, `com`,
   `192.0.2.1`, `*.example.com`, two targets and an excluded name are refused.
   - **From heartbeat to job**: given a shared sensor whose heartbeat names the capability, over the real
     routes, then the lookup is available and the sensor is handed the job. Without the capability it
     gets none.
6. **Old signer** (S5, S8): given a signer that does not know the lookup, then the card says the signer
   refuses it, and nothing else fails.
7. **Closed platform** (S7): given Through a sensor and a resolver address that counts connections, when
   DNS checks, look-alikes, a takeover match and a resolution scan with missing names run, then the count is zero.
8. **Waiting** (S8): each reason once; the exposure list is the same before and after.
   - **Real sensor**: a platform sensor enrolled with default settings answers a DNS job from start to end.
     This runs against a real sensor, not a stand-in.
9. **Setting** (S7): an administrator without the network permission gets 403; a change without a recent
   second factor is refused; the change is audited and the second replica follows within a minute.
10. **Takeover** (S9): given Through a sensor and a takeover match on a name at a listed provider, then
    results are accepted at once, the finding says that it waits for the next DNS check, and after that check the takeover is open with the same
    fingerprint as Direct gives.
   - **Given up**: no sensor for 14 days: the finding says that the takeover could not be confirmed and why,
     the match is counted once, and a later check that can judge it still confirms it.
   - **Internal name**: `db.corp.lan` says so at once and never waits.
   - **Judged and not a takeover**: the alias stays in the organization, or ends at a host that is not on
     the provider list: the finding says neither text, as today.
11. **Broken chain** (S10): DS without a matching key: nothing after the first check, high after the
    second, resolved after the first good one. The zone is down: nothing. The resolver does not
    validate: `not checked`. A resolver with an exception for the domain: `not checked`.
12. **Signature** (S10): ends in two days and unchanged since yesterday: medium. Renewed: nothing.
13. **CAA** (S11): the record is on `example.com` and the certificate on `www.example.com`; `www` has its
    own record; a wildcard certificate with `issuewild`; `issue ";"`. A certificate valid from twelve hours
    after first sight, an unknown authority, or a record that failed to load: nothing.
14. **DKIM** (S12): as scenario 9 of the agreed spec. A domain whose key was replaced: the issue goes with
    the next weekly check. A key in test mode is judged like any key.
15. **Isolation**: another organization's domain, facts and selectors answer 404. A member limited to some
    assets sees facts only for those.

## Permissions and isolation

- Who may do it: the way to ask needs the platform's network permission and the page's second-factor confirmation.
  Selectors need the attack-surface settings permission of the organization.
- Data scope: facts follow the domain asset.
- Another organization: 404. A job carries one organization, and its answer is read by
  organization and job.
- What could be abused, and what stops it:
  - a compromised API asks for names it should not: the signer refuses anything but one domain, and the
    sensor refuses a name outside it;
  - a hostile sensor invents answers: the platform replays the collector's rules and drops what they
    would not have asked. It can still lie about a real question; that is so for every sensor result, and
    only a platform-owned sensor is asked;
  - a hostile zone sends large or strange text: sizes are capped by the contract, and text is shown as text;
  - a selector as a way to ask any name: it is one or more DNS labels, always under `_domainkey.<domain>`.
- Audit: `platform.dns_checks_changed` (old and new way), and the existing event of the monitoring settings
  for selectors.

## Data

- Migration with pull request 2: the check on `sensor_lookup_jobs.capability` allows the new capability. The
  table holds only open questions, so the check runs over a few rows. Going back first removes DNS
  posture jobs.
- Migration with DNSSEC, the first that needs it: table `easm_dns_facts` with organization, domain
  asset, kind, value (JSON), first seen and last checked; key on the first three; removed with the asset.
  A new empty table: no lock on existing tables and no backfill.
- Migration with pull request 3b: table `easm_takeover_sightings` with organization, asset, template, what
  matched, sensor, command, when it was seen, its state (waiting or not confirmed) and the reason; key on
  the first three, removed with the asset. New and empty: no backfill, no lock on existing tables.
- Existing data: unchanged. Exposures keep their fingerprints when the way changes.
- Size: up to four rows per registrable domain. 10,000 domains give 40,000 rows, read by key.
- Time: a job with 50 names asks about 150 questions, 8 seconds at the sensor's 20 questions a second.
  500 domains with 2,000 names take about 10 minutes. Look-alikes are asked one job each, at most 300 an
  hour per organization as today, about one second each.

## Interface

- Outbound connections, section "DNS checks":
  - Direct: "The platform asks its own DNS resolver."
  - Through a sensor: "A platform sensor asks. The platform needs no DNS access for these checks."
    And in one line: "Names left out by a scan are not checked against wildcards."
    Below it, one line with the state: "Ready", or the reason of S8.
- Monitoring card, DNS checks, when waiting: "Waiting for a platform sensor. Results below are from
  <date>." The other reasons get one sentence each, with what to do.
- Domain page, section "DNS": DNSSEC (Not signed, Signed, Broken, Not checked), Allowed certificate
  authorities (names, or "Any"), DKIM keys (selector, type, length), each with the time of the check.
- Monitoring settings: "DKIM selectors", at most 50, one per line.
- Exposure titles: "example.com: DNSSEC is broken", "example.com: DNSSEC signature ends on 12 Jan 2027",
  "www.example.com: certificate from an authority you do not allow". DKIM is a line in the existing weak
  e-mail exposure.
- API: `GET` and `PUT /api/v1/admin/settings/dns-checks`; `dns_unavailable_reason` and `dkim_selectors` in
  `/api/v1/easm/settings`; `dns_facts` on the domain asset.

## Order of work

Each pull request ships alone and changes one thing.

| # | Content | Delivers |
|---|---|---|
| 1 | The platform's DNS client can ask what the collector asks (DNSSEC flags, DS, DNSKEY, CAA, signatures). Today's rules read collected answers. Still Direct only, no visible change but one: a name server in a private range is never asked, also when the operator opened that range; the asset then says "Not checked" and why, and open exposures stay open | S1, S2, S3, S6 |
| 2 | Lookup jobs carry DNS posture; signer rule; limit on jobs in flight. The platform keeps the capability from a shared sensor's heartbeat (its manifest and config report are refused, so nothing may depend on them). Not used by anything yet | S4, S5 |
| 3a | One switch in front of the DNS checks, look-alikes and the name check after a scan; what happens while nothing can be asked. Always Direct, not used yet | S7, S8, first part |
| 3b | A takeover match that waits for the next DNS check, and what the finding says when none can confirm it | S9 |
| 3c | The setting and what the pages say while waiting. Last, when everything already obeys the switch | S7, S8 |
| 4 | Facts table, DNSSEC facts and exposures | S10, S13 |
| 5 | CAA facts | S11, first part |
| 6 | DKIM facts, rules and selectors | S12 |
| 7 | The certificate rule with its list of authorities | S11, second part |

Pull request 2 goes out in a release before 3 is used, so that the signer of an installation is new
enough. All of it comes after the domain expiry checks and their second alert. The setting refuses Through a sensor with a clear reason while that is not so.

## Out of scope

- Asking the sensor about names a resolution scan left out. A later slice, after pull request 7.
- Showing the state of a shared sensor's resolver before it has answered a job. The answer itself says
  whether the resolver validates.
- Proving that an organization owns a domain, by a DNS record. This is a security decision and stays with
  the platform's own resolver. A platform without DNS access cannot do it, as today. The page
  must say so and what to do (allow the platform's resolver to answer for that domain), instead of failing
  silently. Pull request 3 adds that text.
- Name lookups the platform makes to reach its own services, such as webhooks, or to check a scan
  target against the allowed networks.
- More than one DNS job at a time on one sensor.

## Open questions

All answered as recommended.

| Question | Answer |
|---|---|
| May a job name a domain below the registrable one? | No. A first answer was yes, because the e-mail check was thought to cover such names today. It does not. The sensor accepts them, but the signer stays with what is needed. |
| Confirm a takeover through a sensor up to an hour later than Direct? | Yes, and the finding says that it waits. The other choice is to hold scan results until a sensor answers. |
| How many DNS jobs at once? | Two, as a constant, shared fairly between organizations. |
| Is domain ownership proof also asked through the sensor in sensor mode? | No, see Out of scope. The setting's help text says so, and the ownership page says what to do. |
| Do we show "Any" when there is no CAA record? | Yes, as a fact without a warning. |
| Which selectors are in the default list? | `default`, `dkim`, `mail`, `selector1`, `selector2`, `google`, `k1`, `k2`, `k3`, `s1`, `s2`, `mandrill`, `zoho`, `pm`, `protonmail`, `protonmail2`, `protonmail3`, `fm1`, `fm2`, `fm3`, `mxvault`, `smtpapi`, `sig1`, `key1`, `key2`. |

## Tests

Filled in by each pull request.

| Requirement | Test |
|---|---|
| S1, S2 | `internal/app/easmdns`: `TestCollectedAnswersJudgeTheSame`, `TestMissingAnswerIsNotNoRecord`, `TestManyNameServers`, `TestPrivateNameServerKeepsTheExposure`; `pkg/dnsprobe`: `TestAsk_RecordedZones`, `TestAsk_ServerPolicy` |
| S3, S6 | `internal/app/easmdns`: `TestNamesAreAskedPerDomain`, `TestCutCollectionConcludesNothing`, `TestNothingAskedNothingDecided`, `TestWildcardRecordIsStillChecked`, `TestEmailAsksRegisteredDomainsOnly` |
| S4 | `internal/app/lookupjob`: `TestAskTakesTurns`, `TestAskGivesUpItsTurn`; `internal/infra/postgres`: `TestLookupJobRepository_CreateBelow_DB` |
| S5 | `internal/signer`: `TestSign_LookupRules`; `internal/infra/http/routes`: `TestDNSPosture_HeartbeatToJob_DB`; `internal/app/easmdns`: `TestThroughSensorIsTheSameAsDirect`, `TestThroughSensorChecksTheAnswer`, `TestInternalNamesNeverReachASharedSensor`; `tests/integration`: `TestMigrationLookupJobsDNSPosture` |
| S7, S8 (first part) | `internal/app/easmdns`: `TestRoutedAsksOnlyTheChosenWay`, `TestNoSensorLeavesNamesDue`, `TestSensorGoesAwayHalfWay`, `TestNoAnswerInTime`, `TestInternalNameHasItsOwnOutcome`; `internal/app/easm`: `TestLookalikesWaitForTheSensor`, `TestCutLookalikeCollectionDecidesNothing`; `internal/app/ingest`: `TestProbeUnless`; `internal/infra/postgres`: `TestEASMDNSRepository_UncheckedIsNoFailure_DB` |
| S14 | `internal/app/easmdns`: `TestExcludedIsNeverAskedDirectly`, `TestNameServerOnAnExcludedServersAddress`, `TestUnreadableExclusionsAskNobodyDirectly`, `TestExclusionKeepsTheExposure`, `TestNotExcludedIsStillJudged`, `TestHeldBackIsNotSilent`, `TestAliasOfAnExcludedNameIsNotAsked`; `internal/server`: `TestNameServersAreAskedDirectly_DB` |
| S7 to S9 (rest) | |
| S10, S13 | |
| S11 | |
| S12 | |
