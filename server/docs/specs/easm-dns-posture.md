# DNS posture through a sensor, then DNSSEC, CAA and DKIM

- Status: Agreed
- Design: [RFC-036 External attack surface management](../rfcs/RFC-036-easm.md);
  today's checks: [EASM DNS checks](../architecture/easm-dns-checks.md)

## Problem

The DNS checks (dangling records, SPF, DMARC, MTA-STS, TLS-RPT) ask the platform's
own resolver. An installation whose platform may not reach the internet has no DNS
checks. Three common weaknesses are not checked at all: a broken DNSSEC chain, which
takes a domain offline for many visitors; certificates issued by an authority the
owner did not allow (CAA); and weak DKIM keys. It is solved when every DNS check works
with the platform's DNS closed, and the three weaknesses are reported without noise.

## Requirements

Where the question is asked:

- **R1.** An administrator of the installation chooses how DNS checks ask: **Direct**
  (the platform's resolver) or **Through a sensor** (a platform-owned sensor). In sensor
  mode the platform sends no DNS question for any organization, look-alike and
  takeover checks included.
- **R2.** Both ways give the same exposures for the same DNS data: one collector and one
  set of rules, only the carrier differs.
- **R3.** There is no silent switch between the two. Without a sensor that can answer, the
  checks are shown as waiting, with the reason, and nothing is raised or resolved.
- **R4.** The sensor reports raw answers and never judges. A failed question is reported
  as failed, never as "no record".
- **R5.** A job names one registrable domain and names at or below it. The sensor asks
  about nothing else, except names it finds itself while following an answer (an alias
  target, a name server, an SPF include). The platform cannot use it as a general
  resolver.
- **R5a.** A job ends within its limit whatever the zone does. A zone that answers slowly
  costs at most 80 seconds, five questions in a row without a response end the job, and a
  name server that did not answer is asked once. What was collected is kept; a set that
  was cut says so, and nothing is concluded from it.
- **R5b.** A name server address that is private or reserved is never asked. It is
  reported as such, so a person sees why the delegation was not judged.

What is new to check:

- **R6. DNSSEC.** The domain shows `not signed`, `signed`, `broken` or `not checked`.
  Broken twice, at least an hour apart, raises a high exposure. A signature with less than
  3 days left that did not change between two checks a day apart raises a medium one.
  Not signed raises nothing.
- **R7. CAA.** The domain shows which authorities may issue. No CAA record raises nothing.
  A certificate from an authority the record did not allow raises a medium exposure, only
  when the certificate was issued after we first saw that record and the authority is known
  to our list.
- **R8. DKIM.** A default list of common selectors, plus selectors an organization adds.
  An RSA key under 1024 bits is a medium issue and exactly 1024 bits a low one, inside the
  existing weak e-mail exposure. "No key found" is shown as a fact and raises nothing.

## Acceptance scenarios

1. **Closed platform** (R1): given sensor mode and a platform that cannot reach port 53,
   when the checks run, then all of them conclude, and the platform opened no DNS connection.
2. **Same result** (R2): given one recorded zone with a dangling alias, a lame delegation, a
   third-party takeover and weak SPF, when it is checked Direct and through a sensor, then
   the exposures are equal, fingerprints included.
3. **No sensor** (R3): given sensor mode and no connected sensor, an old one, or one that
   stops halfway, then the page says why, open exposures stay open, and Direct is not used.
4. **Resolver trouble** (R4): given SERVFAIL, REFUSED or a timeout, then the answer carries
   the failure and the check concludes nothing.
5. **Outside the job** (R5): given a name outside the domain, an address, two targets, a
   wildcard or an unknown set, then the signer or the sensor refuses it and asks nothing.
6. **Whose sensor** (isolation): given an organization's own sensor, then it is never
   offered such a job and is refused if it asks. An answer reaches only the organization
   the job was signed for.
   - **Slow zone** (R5a): given a zone that answers each question after some seconds, one that
     never answers, and a DNS client that ignores its deadline, then the sensor slot is free
     again within the limit, the finished sets are used and the cut ones conclude nothing.
   - **Private name server** (R5b): given a delegation to 10.0.0.53, 169.254.169.254, 127.0.0.1 and
     240.0.0.1, then none of them is asked, each is reported as a private address, and the
     delegation is not called broken.
7. **DNSSEC** (R6): valid chain: signed. No DS at the parent: not signed. DS without a
   matching key: broken after the second check. A resolver that does not validate: not
   checked. A provider that signs with two-day signatures and renews them: signed, no exposure.
8. **CAA** (R7): records inherited from the parent name; `issuewild` for wildcard names; `;`
   means nobody. A certificate older than our first sight of the record, or an authority we
   do not know: no exposure.
9. **DKIM** (R8): 512, 1024 and 2048 bits, Ed25519, a revoked key (`p=` empty), a zone that
   answers every name with the same text (not a key), a domain that sends no mail.
10. **Selectors**: a member without the settings permission gets 403, another organization
    404; more than 50 selectors, or a value that is not a DNS label, is refused.

## Order of work

Each row ships and is released before the next one uses it. The contract and the
sensor carry all five sets from the start (`delegation`, `email`, `dnssec`, `caa`, `dkim`,
and `presence` for look-alikes), so DNSSEC, CAA and DKIM need no second sensor release.

| # | Repository | Content | Delivers |
|---|---|---|---|
| 1 | contract | capability `check.dns_posture@1` (passive, run as a lookup job); package `dnsposture`: input, output, limits, name rules, and the collector as pure code over an `Asker` interface, with recorded zones as test data | R2, R4, R5 |
| 2 | sdk-go | DNS client for the collector (UDP and TCP, DNSSEC flags, rate limit, public addresses only for direct questions to name servers); lookup-job handler; conformance tests on the recorded zones | R4, R5 |
| 3 | sensor | tool `dnsposture` on platform-owned sensors, resolver setting, `doctor` check (reachable, validating or not); release | R1 |
| 4 | server | signer accepts the new lookup and its name rules; checks judge the collector's output; Direct uses the same collector; the setting; waiting state on the pages; look-alikes and takeover follow | R1 to R5 |
| 5 | server | DNSSEC facts and rules | R6 |
| 6 | server | CAA facts; then, as its own pull request, the certificate rule with the list of authorities | R7 |
| 7 | server | DKIM facts, rules and the selector setting | R8 |

## Contract

- Input: `domain`, `names` (at most 50), `sets`, `dkim_selectors` (at most 75).
- Output: `resolver_validates`, and `answers`: name, type, asked (`resolver`, or the name
  server's address), checking disabled or not, response code, authenticated flag, records, or
  why there is none. At most 4,000 answers and 2 MiB; a set that was
  cut says so and why.
- One collection takes at most 80 seconds of the 100 a lookup job has. A large domain is
  split into several jobs.
- The platform replays the collector's rules over the answer: an answer the rules would not
  have asked for is dropped, and a set that lacks one is not complete.
- The contract has no public suffix list (it has no dependencies). The platform and the
  signer make sure that `domain` is a registrable domain.

## Permissions and isolation

- Who may do it: the mode is an installation setting (administrator, recent second factor,
  audited). DKIM selectors belong to the organization's monitoring settings.
- Data scope: unchanged; exposures and facts sit on the domain asset.
- Another organization: jobs are signed for one organization and answers are read by
  organization and job id, as for certificate lookups.
- What could be abused, and what stops it: a compromised platform could try to look up any
  name (signer and sensor both check R5). A sensor or resolver could lie: its answer is
  checked against the job, sizes are limited, and text is shown as text. Name server
  addresses from DNS data must be public addresses. The names go to the chosen resolver, as today.
- Audit: a mode change and selector changes.

## Data

- Migration: a table of DNS facts per organization, domain and fact (value, first seen, last
  checked), needed for "first seen" and "unchanged between two checks". No backfill.
- Existing data: exposures keep their fingerprints when the mode changes.
- Size: five facts per registrable domain. Questions per domain and day: about 10 today,
  4 more for DNSSEC and CAA; DKIM about 30, asked weekly.

## Interface

- Platform settings, Outbound connections, "DNS checks": Direct, or Through a sensor.
  Upgrades keep Direct. The bundled installation proposes the sensor when one is connected.
- Domain asset: DNSSEC, allowed certificate authorities, DKIM, each with the last check.
- Exposures: `misconfiguration` (DNSSEC), `ssl_issue` (certificate authority) and the existing
  `email_security_weak` (DKIM). No new exposure type.

## Out of scope

- DNS questions run by an organization's own sensor (internal zones).
- Validating signatures ourselves; the sensor's resolver does it.
- Fetching the MTA-STS policy file, BIMI, transfer locks, DNS blocklists.

## Open questions

| Question | Answer |
|---|---|
| Put all sets in the first contract and sensor release? | Yes. One sensor release instead of four, and an organization gets each new check with a server update. |
| Where does the collector live? | In the contract module, as pure code without network access. The server does not import sdk-go, and two collectors would drift apart. |
| Fall back to Direct when no sensor answers? | No. The checks show that they wait, with the reason. |
| Warn when any DNSSEC signature has under 3 days left? | No. Several large providers always sign for about two days. R6 asks for an unchanged signature as well. |
| How do we match a certificate's authority to a CAA name? | They are different texts, so a maintained list is needed. Facts first, the rule in its own pull request; an unknown authority never alarms. |

## Tests

Filled in by each pull request.

| Requirement | Test |
|---|---|
| R2, R4, R5, R5a, R5b (contract) | contract `dnsposture`: `TestRecordedZones`, `TestFailuresAreAnswers`, `TestSlowZoneEndsWithTheBudget`, `TestStuckAskerDoesNotHoldTheJob`, `TestCheckInput`, `TestValidate` |
| R1 to R5 (server) | |
| R6 | |
| R7 | |
| R8 | |
