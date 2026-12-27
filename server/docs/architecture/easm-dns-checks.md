# EASM DNS-only checks: dangling DNS and email posture

> RFC-036 P1. Built. Passive (tier T0): the platform asks its own recursive
> resolver about the tenant's names. The only direct queries are DNS
> questions about the tenant's own name to the name servers of its parent
> zone and of its delegation, for the lame-delegation check below. Nothing is
> sent to the tenant's hosts or to the CNAME targets, and no HTTP request is
> made.

## What runs

A daily controller (`internal/infra/controller/easm_dns_checks.go`, name
`easm-dns-checks`) runs two checks for every active tenant that has the
`attack_surface` module (O10). They are **on by default** (decision E3). The CT controller also runs both checks for a tenant right
after that tenant's CT sweep, so a name CT just promoted is checked in the
same pass, not a full interval later (names checked within the re-check
window are not asked again):

| Check | Names | Finds | Exposure type |
|---|---|---|---|
| Dangling DNS | active `domain` and `subdomain` assets | a CNAME whose target does not exist; a delegation whose name servers do not exist | `dangling_cname`, `dangling_ns` |
| Email posture | active `domain` assets that are registrable domains (subdomains inherit the organisation's DMARC policy), plus root-domain seeds (discovery on) and verified domains that no domain asset covers, checked by name (22c B3; state in `easm_dns_name_state`, migration 001017; the exposure is linked to no asset until a domain asset exists, whose first check clears it) | SPF, DMARC, MTA-STS and TLS-RPT gaps | `email_security_weak` |

**Answers first, rules second.** A run takes the due names of one domain (at most
50) and collects every answer the check needs (`Collector`; what is asked is fixed by
`contract/dnsposture`). The rules then read those answers and ask nothing themselves, so they
judge the same whatever way the answers came. A question that is not among the answers decides
nothing: it is never read as "no record". One collection ends after 80 seconds; a name it did not
reach is not marked as checked and goes first in the next run. A wildcard record is checked through
a made-up name below it (`openctem-wildcard-check`).
Spec: [DNS posture on the server](../specs/easm-dns-posture-server.md).

Code: `internal/app/easmdns` (collection, checks, service), `pkg/dnsprobe` (DNS client),
`internal/infra/postgres/easm_dns_repository.go`, migration 000325.

**Attribution and scope.** The checks run the platform's own resolver, so
they only ask about names that are the tenant's (research/84 F9):

- a name in the inventory is always checked: attribution `confirmed`,
  `dependency` or `monitor_only`, or no attribution record (legacy, counted as
  confirmed; RFC-054 §4.4);
- a name awaiting review (`needs_review`, `candidate`; what a sensor report
  creates) is checked only while an active, unexpired `domain`, `subdomain` or
  `email_domain` scope target of the tenant covers it (`x` is exactly x,
  `*.x` / `**.x` is x and every name below it) and no active, approved
  domain exclusion matches it. A dangling record under the tenant's own scope
  is worth knowing before anyone has confirmed the host; a name outside it may
  be anyone's, and checking it would let a tenant, or a hostile sensor
  reporting arbitrary names, use the platform as a DNS reconnaissance tool
  against third parties;
- a `rejected` name is never checked.

**Exclusions.** An exclusion means "do not test this system". A lookup through the platform's resolver
does not touch the system, so an inventory name is still looked up when it is excluded. Nothing excluded
is asked **directly**, which only the lame delegation check does (below): not about an excluded name,
and no name server that is excluded by its own name, by an alias, or by the address that would be
dialled. When the exclusions cannot be read, no name server is asked directly. The delegation is then
not judged: the outcome is `excluded` (`unknown` when the exclusions could not be read), the asset's
Coverage says "Not checked", an open exposure stays open and none is raised.

The filter is one tenant-scoped query (`DueTargets` in
`easm_dns_repository.go`), matched the same way as the scope coverage count.
A name that leaves the scope simply stops being due; its open exposures stay
as they are until a person or a later in-scope check resolves them.

**One way, no fallback.** Everything that asks DNS for these checks goes through one switch
(`easmdns.Routed`, `internal/server/dns_way.go`): the checks, look-alikes, and the check of names a scan
left out. Today it always says "directly". When the chosen way cannot answer, nothing is asked another
way: the run ends, the names that are left stay due, and what was found before stays with its date. One
domain without an answer in time goes to the end of the line; two in a row end the run. An undecided
check counts as no failure of the asset, so no alert or pause follows from it.

**Look-alike domains** follow the same rule. A candidate whose answers are incomplete, or whose name server
question fails, keeps its last known answer and is checked again. When only the question for its addresses
or its mail servers fails, the last known answer to that question stays and the rest is saved.

**Through a platform sensor (built, not used yet).** `ThroughSensor` collects the same answers with a
lookup job (`check.dns_posture@1`, the mechanism of
[certificate lookups](certificate-transparency-monitoring.md)):

- the job names one organization and one registered domain. The job signer refuses a public suffix, a
  name below a registered domain, an address and every name that is not registered at a public registry
  (`corp.lan`); the sensor asks only about names at or below the domain. Such internal names are not
  checked on this way, and the check says so;
- only a platform-owned sensor serves it. The platform learns the capability from the sensor's
  heartbeat, since it refuses such a sensor's manifest and config report;
- the answer is replayed against what was asked: other answers are dropped, a broken one is an error;
- at most two jobs wait or run at once on the installation, counted in `sensor_lookup_jobs` for all
  replicas, and organizations take turns. An asker waits 200 seconds from when its job has a place.

## Dangling DNS

For each name: ask for its `A` record. The resolver follows CNAMEs; when the
chain ends in a name that does not exist it answers `NXDOMAIN` **with** the
CNAME chain, which is how the check sees the dangling target (`net.Resolver`
hides this, hence `pkg/dnsprobe`). Names without a CNAME are then asked for
`NS`; a delegation is dangling when its name servers do not exist.

| Finding | Severity | Why |
|---|---|---|
| CNAME (or all name servers) on a registrable domain that is not registered | high | whoever registers that domain answers for the tenant's name |
| CNAME to a provider that [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) marks *Vulnerable*, target `NXDOMAIN` | medium | anyone can claim that name at the provider. Medium until a sensor confirms (nuclei `takeover`, T1) — the exposure carries `confirmation: pending` |
| all name servers of a delegation missing (their domain registered) | medium | the zone does not resolve; one registration away from takeover if the provider allows it |
| some name servers missing | low | broken redundancy |
| every delegated name server exists but none answers authoritatively for the zone (lame delegation) | medium | the name does not resolve; at many DNS providers whoever creates the zone on those servers controls it |
| some delegated name servers lame | low | broken redundancy |
| CNAME to any other missing target | low | a broken record, not a known takeover path |

"Registrable domain" is one label below the ICANN public suffix. Private
suffixes in the Public Suffix List (`azurewebsites.net`, `herokuapp.com` …)
are deliberately ignored there: a missing `x.azurewebsites.net` is a
provider-claimable name, reported with the provider, not an unregistered
domain.

**Fingerprints.** `internal/app/easmdns/fingerprints/can-i-take-over-xyz.json`
is the project's `fingerprints.json`, copied unmodified, under CC BY 4.0 (the
FSF lists it as GPLv3-compatible); attribution and the source commit are in
`fingerprints/NOTICE.md`. Only `service`, `cname`, `status` and `nxdomain` are
read.

## Takeover confirmation

A `dangling_cname` stays medium with `confirmation: pending` until a sensor
confirms it. Confirmation is a **nuclei takeover template** (tagged
`takeover`, or a template id `<provider>-takeover[-detection]`) that matches
the same name in a scan the tenant ran (`internal/app/ingest/takeover.go`,
`internal/app/easmdns/takeover.go`):

- the report must be bound to a command the tenant's sensor ran (RFC-040
  §5.3), and the asset must be one the report created or the command's
  targets cover; unsolicited reports, uploads and imports confirm nothing;
- the asset must have an **active** `dangling_cname` from this check; a
  template match alone (an HTTP fingerprint) never raises a high;
- the platform then raises `subdomain_takeover` (**high**, migration
  000485; details: template, sensor, command, matched text, the
  dangling exposure) and sets `confirmation: confirmed` on the
  `dangling_cname`.

**No new probe path.** The confirming request is an ordinary tenant scan,
which went through the active-probe gate (scope exclusions, attribution:
only confirmed assets, zones; see
[active-probe-gate.md](active-probe-gate.md)) before the command existed.
Nothing is dispatched from here.

**Lifecycle.** The takeover shares the name's identity with the DNS check: a
check that finds the CNAME fixed (or replaced by a delegation) resolves the
takeover with the `dangling_cname`, and a takeover this check resolved is
reopened by the next confirmation. A person's resolution is never reopened.

From v0.20.0: "fixed" means the name points into the organization (its own
registrable domain, a confirmed root, confirmed addresses outside provider
space, or no record). A missing target that now answers from a third party
keeps `dangling_cname` open and raises a suspected `subdomain_takeover`; a
takeover template match on a name whose CNAME chain ends at a listed provider
is confirmed without an earlier DNS-only record (`provider_unclaimed_page`).

**Addresses in a takeover exposure.** It names the public addresses the name
answers from and says "a private address" for others. The rule is
`contract/addrscope`, for IPv4 and IPv6. Rows stored earlier keep their values
and are read the same way (`pkg/domain/exposure/shown.go`), a search included;
the next check writes them the new way. The names of the alias chain and its
target stay as DNS gave them: they are what makes a takeover understandable. The
scan preview follows the same rule for addresses, and still says which zone a
target goes to, because that is its purpose.
Flow diagram and response classes: [easm.md](easm.md#4p-dangling-dns-lifecycle-built).

```mermaid
sequenceDiagram
  autonumber
  box Tenant sensor, gated scan
  participant N as nuclei takeover templates
  end
  box API
  participant I as ingest, command-bound report only
  participant T as easmdns.TakeoverConfirmer
  participant DB as Postgres, tenant-scoped
  end
  N->>I: findings on the command's targets
  I->>T: ConfirmTakeovers(tenant, sightings with template, sensor, command)
  T->>DB: OpenDanglingCNAMEs(tenant, sighted assets)
  opt no open dangling_cname, resolver set (v0.20.0)
    T->>T: providerHosted: CNAME chain ends at a listed provider outside the name's domain
  end
  T->>DB: MarkConfirmed on the dangling_cname
  T->>DB: BulkUpsert subdomain_takeover high
  T->>DB: ReopenAuto: only takeovers the DNS check resolved
  Note over T: a template match with no dangling record and no provider chain raises nothing
```

## Email posture

DNS TXT only:

| Check | Raised when | Severity (mail domain / domain without MX) |
|---|---|---|
| SPF (RFC 7208) | missing | medium / low |
| | more than one record (permerror) | medium |
| | `+all` | high |
| | `?all`; no `all` and no `redirect` | low |
| | more than 10 DNS-querying terms after following `include`/`redirect` (at most 20 records fetched, loops counted once) | medium |
| DMARC ([RFC 9989](https://www.rfc-editor.org/rfc/rfc9989), which obsoletes RFC 7489) | missing | medium / low |
| | more than one record | medium |
| | `p=none` or no `p` (RFC 9989 treats it as none) | low |
| | test mode `t=y`, or the legacy `pct` below 100 | low |
| | `sp=none` under an enforcing `p` | low |
| | no `rua` | info |
| MTA-STS (RFC 8461) / TLS-RPT (RFC 8460) | TXT record missing on a domain with MX | info |

An exposure is raised only when at least one issue is low or above; info
items ride along in `details.issues`. A domain with a null MX (`MX 0 .`) is a
non-mail domain: it should still publish `v=spf1 -all` and an enforcing
DMARC record, and gaps there are low.

**Not checked:** DKIM (it needs the selector, and guessing selectors is a
brute-force probe; a tenant-provided selector list is future work) and the
MTA-STS policy file (fetched over HTTPS from the tenant's host, not DNS-only).

## Lifecycle of an exposure

- Found: upserted by fingerprint (source `easm_dns`; the title carries only
  the name, so a record that changes target keeps one exposure).
- Fixed: the next check that finds nothing resolves it, with a state-history
  row and the note `Resolved automatically: …`.
- Broken again: the same exposure is reopened — only if this check resolved
  it. A person's resolution, acceptance or false-positive mark is never
  touched.
- Resolver failure (SERVFAIL, timeout): nothing is concluded, raised or
  resolved; the outcome `unknown` is stored.

**Lame delegation.** When the resolver answers SERVFAIL for a name (what a
lame delegation looks like through a recursive resolver), the check
(`internal/app/easmdns/lame.go`):

1. finds the parent zone by asking the resolver for `NS` of each ancestor,
   stopping at the registrable domain, so public-suffix (TLD) servers are
   never asked;
2. asks up to 3 addresses of the parent's name servers for the name's `NS`
   **without recursion** (RD=0) and reads the referral
   from the authority section (an authoritative answer means the name is not
   delegated: nothing concluded);
3. asks each delegated name server (at most 8, 4 addresses each) for the name's `SOA` without
   recursion; a server that does not answer authoritatively is lame, one that
   does not exist is missing.

All servers lame or missing: `dangling_ns` medium with `lame_name_servers` in
the details; some: low; none: nothing concluded (`unknown`, the SERVFAIL has
another cause, e.g. DNSSEC). **Safety:** every server address comes from DNS
data. The collection refuses every private or reserved address
(`contract/addrscope`), also in a range the operator opened for other uses, and the
client checks the address again under the platform's SSRF policy
(`httpsec.IsIPBlocked`) before anything is sent, always to port 53, through the
same rate limiter and time bound. A delegated server reachable only at a refused
address is not judged at all, so a private name server is never called lame.
When that leaves nothing to judge (also when the parent zone's own servers are
private, as in a split zone), the outcome is `private_name_server`: the asset's
Coverage says "Not checked", names the server (never its address), and an open
exposure stays open. When a name server is left out because of an exclusion, the
delegation is not judged at all, also when other servers could be asked.

## Scale and politeness

- One rate limiter for all tenants (`EASM_DNS_QPS`, default 20 queries/s),
  one question at most twice and 5 s in all, UDP with TCP retry on truncation,
  at most 64 records per response. Five questions in a row without an answer end a
  collection.
- Per tenant and check: names checked longest ago first, at most
  `EASM_DNS_MAX_NAMES_PER_RUN` (500) per run, a 30-minute budget, a name
  checked within 5/6 of the interval is not due (restarts do not re-check),
  and a per-tenant controller lease (`easm_dns:<tenant>:<kind>`, RFC-046 P1.8) so two API replicas never run the same
  tenant's check at once. State: `easm_dns_check_state`.

## Configuration

| Variable | Default | |
|---|---|---|
| `EASM_DNS_CHECKS_ENABLED` | `true` | on by default (decision E3); each tenant's run holds a controller lease and the per-run cap, QPS and budget bound it. `false` turns the checks off platform-wide |
| `EASM_DNS_RESOLVER` | first `nameserver` of `/etc/resolv.conf` | `host[:port]` of a recursive resolver |
| `EASM_DNS_QPS` | `20` | |
| `EASM_DNS_CHECK_INTERVAL` | `24h` | RFC-036 O9: daily light checks. The platform default; a tenant may set 6 h to 168 h or turn the checks off (`/api/v1/easm/settings`). The controller ticks hourly and checks a name once its window passed |
| `EASM_DNS_MAX_NAMES_PER_RUN` | `500` | |

The resolver sees which names the tenant owns. Point `EASM_DNS_RESOLVER` at
an internal resolver if that matters; a public resolver also works. Its
answers may be cached for up to the record TTL, so a fix can take that long
to clear.

## Cadence tiers (O9)

O9 sets the fastest shared cadence at **Tier A: daily light checks and weekly
nuclei**. These DNS checks are the daily light part for every name (they are
cheap and passive), so they do not wait for tiers. The weekly nuclei part is a
sensor scan: today a tenant expresses it as a **weekly scan configuration**
(`schedule_type=weekly`, nuclei, on an asset group of its Tier A assets);
the scan gate skips members that are not confirmed. The platform creates no
scan schedule by default — nothing scans a tenant's hosts unless the tenant
sets it up. Automatic tier assignment
is RFC-036 P4.

## Related

- [easm.md](easm.md), RFC-036 and its
  [assurance appendix](../rfcs/RFC-036-appendix-assurance.md).
- [certificate-transparency-monitoring.md](certificate-transparency-monitoring.md):
  the other daily passive collector.
