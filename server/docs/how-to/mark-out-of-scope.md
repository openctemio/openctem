# How to mark things out of scope, and how it reaches sensors

> Tenant how-to: the ways to say "do not scan this", what each one does, and
> every place the platform and the sensor enforce it. Design:
> [RFC-054](../rfcs/RFC-054-scope-model.md) (§6.5 refusals, §15 inventory
> first, §16 unclassified assets); architecture:
> [active-probe-gate.md](../architecture/active-probe-gate.md).

---

## 1. Pick the right tool

| You want | Use | Who | Effect |
|---|---|---|---|
| Never scan a name, address, range, URL or path, whoever owns it | **Exclusion** (Scoping > Out of scope > Add, or the inventory's bulk **Mark out of scope > Exclude**) | scope write; in the Strict scan approval mode it waits for an exclusion approver other than you | Wins over every scope entry and every setting. Scans leave the target out, and ranges are cut around it. |
| Say an asset is not your organization's | **Not ours** (asset Ownership tab, the inventory's bulk **Mark out of scope > Not ours**, or the addresses card on Attack surface > Suggestions) | assets write | The asset (and names under a rejected name) is never actively scanned and never suggested again. Undo forgets the decision. |
| Stop scanning something that is in scope | Remove or deactivate its **scope entry** (Scoping > In scope) | scope delete / approve | Unclassified assets may still be checked (section 4); add an exclusion to stop those too. |
| Keep an asset in the inventory but out of sight | **Archive** (inventory) | assets write | Hides it from the default list; it does not change scanning. |

Every exclusion has a **kind**: *Do not scan* (the default: yours, but must
not be scanned; its findings stay open), *Not ours* or *Retired*. A
permanent Not ours or Retired exclusion closes the open findings of what it
matches as **Asset out of scope**; removing it, giving it an end date or
changing it to Do not scan reopens them. "Not ours" on an asset does the same
for that asset. An exclusion with an end date only pauses scanning.

Changing the end date of an exclusion that is in effect:

- **A later end date** keeps it in effect at once, in every scan approval
  mode: it only protects the target for longer, so no one has to approve it
  again. The change is in the audit log with the old and the new end date,
  and the exclusion approvers get a notice.
- **An earlier end date** lets scans reach the target sooner. In the Strict
  scan approval mode it needs an exclusion approver other than the person who
  asked for the exclusion, who signs in again to confirm; administrators get
  a notice.

A finding closed as out of scope was not fixed, and nothing presents it as
fixed:

- it is not counted as remediated (MTTR, fix rate, CTEM cycle figures);
- it leaves the SLA (`not_applicable`, neither met nor missed); re-including
  the asset reopens it with the deadline it had, so excluding and
  re-including never resets a clock;
- a linked Jira issue gets a comment saying so and is not moved (when the
  integration's outbound sync is on); a linked GitHub issue is left open;
- its remediation task ends *closed without a verified fix* once all of its
  findings are closed;
- every close and reopen writes a `finding.status_changed` audit entry naming
  the exclusion and its kind (or the "Not ours" decision); closing a
  critical, P0 or KEV finding is high severity.

When a Not ours or Retired exclusion would close **critical, P0 or KEV**
findings, the dialog shows how many and asks you to confirm; the API refuses
the request with `EXCLUSION_CLOSES_CRITICAL_FINDINGS` (409, details
`critical_findings`) until it carries `confirm_critical`. If the asset is
still yours, choose Do not scan instead: its findings stay open and keep
counting.

Putting back an exclusion that was lifted and approving a waiting one ask the
same, with the number at that moment. When an organization leaves Strict, a
waiting exclusion that would close such findings stays waiting until a person
confirms it; the Scope page says so.

Only decisions made after the feature went live close findings: an asset
already marked "Not ours" before then stays unscanned and keeps its findings
open until someone decides again. With limited data access (no full data
access) you can close findings only with an exact rule (one hostname or IP
address, no wildcard, network or range), because a broader rule is matched
again on every pass and would also reach assets you cannot see; ask someone
with full data access for those.

Every action in the inventory answers with an Undo toast. Undoing an
exclusion widens scope, so it asks you to re-authenticate.

Where an exclusion needs approval, the notice says "Not in effect yet": scans
can still reach the target until somebody approves, and the notice says who
can. An asset you marked "Not ours" one by one is left out by new active scans at
once, also while its exclusion waits.

## 2. Exclusion kinds

| Kind | Pattern | Matches |
|---|---|---|
| Domain | `old.example.com`, `*.legacy.example.com` | the name exactly, or every name under the wildcard; URLs and `host:port` on those names too |
| IP address | `203.0.113.5` | that address, inside any range target as well |
| IP range / CIDR | `203.0.113.0/28`, `203.0.113.10-203.0.113.20` | every address inside |
| Path | `app.example.com` + `/admin` | requests under that path on that host (crawls, template scans and other jobs that request paths) |
| URL | `https://app.example.com/api` | that URL with any query, and what is under it (`/api/v1`, not `/apis`) |

A URL entry covers one scheme and port; `*://` covers http and https.

- `https://app.example.com` or `https://app.example.com/` is the whole site.
- An entry with a query (`https://app.example.com/search?id=7`) covers that query
  on that path only. For crawls and template scans the whole path is a deny path.
- An entry for `*.example.com` also covers `example.com` itself, as a domain
  entry does: `https://*.example.com/admin` also excludes
  `https://example.com/admin`.
- Parameters in a path do not matter: an entry for `/admin` also covers
  `/admin;v=1/users` and `/a/..;/admin`. An entry written with parameters covers
  only them. Path exclusions read a URL the same way.
- A URL whose path cannot be read (`https://app.example.com/%zz`) is left out when
  its host has a URL exclusion. The run and the scope check say so.
- Excluding one site of a host (`https://app.example.com`, one port, or one scheme)
  leaves the whole host out of crawls, HTTP probes, screenshots, template and web
  application scans, because these tools cannot be kept to one site of a host.
  Path discovery still runs on its other sites, and port scans on the host. The dialog says how many
  more targets this is before you save.
- Excluding one path keeps the host in scans. An HTTP probe then follows no
  redirects on that host, and the run says so. For a site that only redirects to
  another port, the probe shows the redirect and not the page behind it. In a
  workflow the other hosts get jobs of their own. A scan with one tool may put
  them in the same job, and a scan with only one job follows no redirect on any
  of its targets.
- Limit: an HTTP probe also loads the icon a start page points to. The screenshot
  tool, and a probe tool of your own that a sensor declares, have no setting for
  redirects: they may load an excluded path of a host you scan with them. The run
  says so. To prevent it, exclude the host or leave these tools out of the scan.
- Scans give web tools single addresses, never a range. A job created through the
  API with a range is refused when an exclusion names a site or a path on one of
  its addresses. Name the addresses instead.
- An exclusion of one URL does not cover every way a tool or a server may reach
  that site. When no tool may touch it, exclude the host by its name.

In a URL, write the start of the path before a `*`: `https://app.example.com/files/*`.
Web tools can only keep out of a path with a fixed start, so
`https://app.example.com/*.pdf` counts as the whole site. The run names the exclusion and says what to write instead.
The HTTP probe asks only for the start page, the icon and the URL you gave it. When
the entry covers none of these, the probe keeps the host and follows no redirects on it.

A Domain exclusion covers the name, and `host:port` and URLs on it. It also
leaves out the addresses the inventory records for the name: as a bare address,
a URL or `host:port` on it, and inside a range. Runs and the scope check name
the exclusion and when the link was last seen.

- Other names on the same address stay in scope. To stop them too, exclude the
  address.
- A shared front end (see below) is not left out. Neither is an address the
  inventory does not know yet.
- A new exclusion counts at once. An address the inventory links to an excluded
  name later counts within 30 seconds, or within about eight minutes where the
  inventory is so large that reading the addresses takes over 10 seconds.
- The address stays out until someone removes the link between the two in the
  inventory, or the exclusion. It does not end by itself when DNS changes.
- URL and path exclusions leave out what they name, not the address.
- The signer (section 3) checks approved exclusions only. To have it refuse the
  address as well, exclude the address.
- When the addresses cannot be read within 10 seconds, nothing is sent and the
  reason is shown. Queued jobs, workflow steps and scheduled scans are tried
  again.
- When the addresses of excluded names cut a range into more than 4,096 pieces,
  the run is refused and names the exclusion that adds the most.

A Domain or Repository exclusion also counts for the other names of an asset:

- a name it had before it was renamed;
- the name of an asset that was merged into it, and the host name that asset
  recorded;
- the host name it records (`hostname` or `fqdn`).

So a machine you excluded stays out after a rename or a merge, with its
addresses. Other names never put an asset in scope, and reports are stored as
before.

- The run, the preview and the asset page say which name it was and link to the
  exclusion. Someone who may not see exclusions, or the asset, reads only that
  another name is excluded.
- To scan the asset again, remove the exclusion.
- Only the addresses the inventory lists for the asset now are left out. When an
  address goes to another asset and leaves this one, it is scanned again. While
  both list it, the address stays out and the other asset is scanned by its
  name.
- Mark out of scope in the inventory shows how many more assets the exclusion
  leaves out this way, next to the number it matches. Closing findings goes by
  the present name only.

An exclusion of an address also excludes the names that resolve to it, except
when the address is a shared front end inside a range a CDN, edge or hosting
provider publishes: then only the address (bare, `host:port`, URL, inside a
range) is left out, and names served through it are still scanned, port scans
on the web ports only. An address known as an edge only by its network holder's
name counts as dedicated. The exclusion preview lists the names an address
exclusion would also stop.

## 3. How an exclusion reaches the sensor

An exclusion is enforced at every hop, so a planning mistake in one place
cannot reach an excluded target.

1. **Dispatch gate** (every path: scheduled, manual and quick scans, workflow
   runs and each workflow hop, automation, coverage, validation and retests,
   connector scans, `POST /commands`). A target an exclusion matches is left
   out of the job. A range target is cut around excluded addresses and the
   rest is sent as pieces (`198.51.100.0/29` minus `.5` becomes
   `198.51.100.0/30`, `198.51.100.4`, `198.51.100.6/31`); it is never dropped
   whole nor scanned through.
2. **The job carries the exclusions.** A job with a range target carries, in
   `payload.exclusions`, the organization's address exclusions near its
   ranges, covered by the job signature. The sensor walks each range address
   by address and leaves out the job's exclusions, its local policy's
   `targets.deny` and the built-in deny list; naabu also gets them as
   `-exclude-hosts`. An exclusion the sensor cannot read refuses the job.
   Older sensors ignore the key; the platform's cut pieces still keep them
   off excluded addresses.
3. **Web jobs carry the deny paths.** A job that requests web paths
   (crawl, path discovery, templates, web application scan) carries `web_scope`
   with the path exclusions of its hosts; the sensor's forwarder
   refuses every request under a deny path, whatever its method, and checks
   redirects again. A rule that blocks only methods other than GET and HEAD
   (Read-only) limits the whole job to GET and HEAD. nuclei, validation and
   retest jobs with a web scope run only on a sensor whose tool network is
   confined (`net.confined@1`, sensor v0.19.0 or later with its seccomp
   profile); without one they wait or are refused with `NO_CONFINED_SENSOR`.
   A web job that cannot carry its scope is not created.
4. **Re-check at claim.** When a sensor picks a job up, its targets pass the
   gate again: an exclusion added while the job was queued takes the target
   out (or fails the job when nothing is left).
5. **Signed jobs.** With job signing, the signer's own ledger holds the
   approved exclusions and refuses to sign a job that names an excluded
   target. It does not know the addresses of excluded names (section 2).
6. **Ingest drops what was not assigned.** A result for an address outside
   the addresses a range job was given (an excluded address included) is
   dropped, never stored.

## 4. What is scanned without an entry

An inventory asset that no scope entry covers, and that nobody excluded or
marked not ours, is **unclassified**. By default (scope setting
`unclassified_scans`, **Low-impact**) it gets low-impact active checks: a
short list of common ports at a low rate, HTTP GET of `/` and
`/.well-known/*`, TLS and tech fingerprinting, nuclei info templates tagged
tech or exposure. Platform guardrails keep it passive instead when its
address is on a CDN, shared-hosting or cloud network, nothing is known about
its network, names of 3 or more registrable domains point at it, or a name
is under none of your domains; a name that resolves only through a wildcard
DNS record is held until someone confirms it (`wildcard_only`); a scan that names it reports the refusal `guardrailed`. Set the setting to **Off** for
passive only, or to **Full** for the scan's own intensity (still
guardrailed). The Strict scan approval mode always means Off.

**Low-impact** is lighter only on the shared platform sensors of the hosted
service. On your own sensors, and on every sensor of a self-hosted install, it
works like **Full**. `GET /api/v1/scope/settings` reports what really applies
in `not_decided_scans` (`own_sensors`, and `platform_sensors` where they are
judged apart), and the Scope pages say the same.

A port scan of a name reaches only the web ports (80, 443, 8080, 8443) while
an address the name resolves to is not in scope and may not be probed on its
own. Add the address (or your own prefix, offered on the Suggestions tab) to
scope for a full port scan.

Exclusions and "Not ours" always win over all of this.

## 5. CDN, edge and shared-hosting addresses

An address that belongs to a CDN or edge provider (Cloudflare, Fastly, Akamai,
CloudFront and others), a hosting platform or a cloud provider's shared front
end serves many organizations. Scanning it tests the provider's network, not
yours. The platform labels these addresses and leaves the decision to you; it
does not refuse them by itself.

- **Labels:** a name or service served through a provider shows
  **Behind <provider>** in the inventory and the asset drawer. An address in a
  provider's published range shows **<provider> edge** (or *hosting*,
  *shared*), on IP assets and on Scoping > In scope entries. Hover the label
  for the reason.
- **Add to out of scope:** with scope write, click the label on an address.
  A confirm dialog explains why, then adds a *Do not scan* exclusion of that
  address (audited; in the Strict scan approval mode it waits for an
  exclusion approver). From then on no new scan, retest or coverage run starts
  on it; one that is already running may still finish.
- **Names behind the address:** excluding a shared edge address excludes
  only that address. Names served through it keep being scanned (web ports
  only), because a scan of the name reaches your origin through the
  provider, not the provider's own address. The confirm dialog checks this
  for the address before you confirm. Names that have a dedicated address
  inside an excluded range or CIDR do stop being scanned, and the dialog
  lists how many and a sample.
- **Provider ports:** the ports an IP asset on a provider's edge address
  shows are labelled *Provider ports*: they belong to the provider's
  network, not to your open ports. They stay visible.

## 6. Check what was left out

- **Is this in scope?** A target inside an active exclusion is answered with
  the exclusion, even when it also has no scan zone. The steps after the
  deciding one read "Not checked".
- **Before a scan starts**: the scan preview lists the targets exclusions
  would leave out, with the matching rule.
- **After it ran**: the run page shows "N targets left out by exclusions",
  each target (a range shows how many addresses it lost) and the rule that
  matched, linked to Scoping > Out of scope.
- **What one exclusion takes out**: `GET /scope/exclusions/assets?ids=` counts the
  assets you may see that it matches, with their findings;
  `GET /assets?excluded_by=<id>&out_of_scope=include` lists them. A path
  exclusion takes out no asset, so it has no count.
- **What a wider exclusion already covers**: `GET /scope/exclusions?covered=true`.
  Removing these changes nothing that is out of scope now. If you remove the
  wider one later, what the narrower one named comes back too.
- **Any target, any time**: the inventory's scope column and the scan
  dialog's check (`POST /scope/check`) say whether a target may be scanned,
  and why not.

## 7. For operators: switch hiding off

The platform stores whether an asset is out of scope, with its findings and exposures
([how it works](../architecture/out-of-scope.md)). Assets that are not yours, retired or archived and their findings are
left out of the inventory, the findings list, exports, dashboards and attack paths. Exposure lists, approval queues,
other work queues, alerts and deadlines do not use this yet. Rows of an asset that only must not be scanned stay,
labeled "Do not scan". `SCOPE_HIDE_OUT_OF_SCOPE` turns it off for the whole installation:

1. Set `SCOPE_HIDE_OUT_OF_SCOPE=false` for the API and restart it.
2. The next background runs clear the state, so hidden findings are back. Nothing was deleted. The "Do not scan" label stays.
3. Remove the variable and restart to hide them again.

Scanning does not change either way, and findings closed as out of scope stay closed. A background run that fails
shows as a failed `scope-effects` run in the controller metrics; the state keeps its last value until the next good run.

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| The exclusion shows "Pending" | Strict scan approval: exclusions need an approver other than you | Ask an exclusion approver, or decide on Scoping > Approvals |
| A permanent Not ours or Retired exclusion waits for someone with access to all assets | It covers an asset you cannot see, for example on an address of the name | Someone with access to all assets approves it. Until then you can remove your request. **Do not scan** takes effect at once unless Strict asks for an approver |
| A range scan skipped an address you did not exclude | The platform deny list (loopback, metadata, link-local ranges) | Nothing to fix: those are never scanned |
| A port scan of a name found only web ports | An address behind the name is not in scope (section 4) | Add the address or its prefix to scope |
| A name behind a CDN is no longer scanned | Its edge address was added to out of scope (section 5) | Re-include the address, or keep it excluded and accept that the names behind it are not scanned |
| A scan refuses a target as `guardrailed` | A platform guardrail holds it (section 4) | Add its exact scope entry, if it is yours (the refusal offers it) |
| Adding to scope is refused with "The platform does not allow this target as a scope entry" (`DENY_LIST`) | The platform deny list holds the target: loopback and cloud-metadata ranges, and anything the operator added in `SCOPE_DENY_EXTRA` | Only the operator can lift it; ask the platform administrator. The refusal appears above the buttons of the Add to scope dialog, with a Reference line (the request id) to quote |
| Adding to scope is refused with "Government and military domains are blocked on this installation" (`GOVERNMENT_NAME`) | The name is a government or military domain, blocked for every organization on this installation | Your platform administrator can grant an exception for your organization; see [Blocked target names and exceptions](blocked-target-names.md) |
| Adding to scope is refused as `PUBLIC_SUFFIX`, `CIDR_TOO_LARGE` or `SHARED_CODE_HOST` | A public suffix, a public address range above the platform limit, or a code host shared by many organizations | Enter a domain your organization registered, split the range, or name your own namespace such as `github.com/your-org/*` |
