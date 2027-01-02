# Fix a sensor's setup checklist

A sensor checks its own setup when it starts and whenever a result changes:
is its state on a volume, are its scanners installed and working, can it
read the platform's CA certificate, does it inherit a proxy it should not,
is a local policy installed. It sends the results to the platform, which
shows them as the sensor's setup checklist and explains how to fix each
problem for your install type.

Design: [RFC-033 §11](../rfcs/RFC-033-sensor-manifest.md) and
[architecture/sensors.md](../architecture/sensors.md#config-report-the-setup-checklist).

## Where to look

- **Sensors page.** The `config_health` chip on each sensor: `ok`,
  `attention` (a warning), `impaired` (a check failed) or `blocked` (a check
  failed that stops the sensor from doing any work). A sensor with a failed
  or warning check is also `degraded`, with the health reason
  `config_check_failed` or `config_check_warning`.
- **Sensor drawer, Overview.** The checklist, worst first: what the sensor
  saw, why it matters, and a fix. It shows at once when a check needs
  someone; otherwise open "Setup checks" under "About this sensor".
- **API.** `GET /api/v1/sensors/{id}/config-report` (permission
  `sensors:read`) returns the same data.

## Fix a check

1. Open the failing or warning check. Read **why**: it names the setting or
   path the sensor reported.
2. Pick the tab of your install type: **env** (a shell or env file, also the
   lines to add to `docker run`), **compose** (Docker Compose) or **helm**
   (values for the `openctem` chart's `sensor:` block). A tab is missing when
   the fix does not apply to that install type or needs a value the sensor
   did not report.
3. Apply the snippet on the sensor host (or in your values file) and restart
   or upgrade the sensor. The snippets are text: the platform never changes
   the sensor's configuration itself.
4. The sensor runs its checks again at start and sends a new report. The
   check turns to `pass` within one heartbeat.

The values inside a snippet (paths, setting names) come from the sensor's
report and are quoted for the format, so a copied snippet does not run
anything it should not. The wording and the snippets themselves come only
from the platform.

## Common checks

| Check | What it means | Usual fix |
|---|---|---|
| `identity.state_persistent` | The sensor keeps its renewed API key in a directory that is not on a volume. Recreating the container loses the key. | Mount the data volume at `/var/lib/openctem` (or a volume on `SENSOR_STATE_DIR` itself); Helm: `sensor.data.persistence.enabled: true`. |
| `identity.key_renewal` `off_not_persistent` | Key renewal is off because the state is not kept. | Mount the data volume; then `SENSOR_KEY_AUTORENEW=true` (Helm: `sensor.keyAutoRenew`). The old name `PLATFORM_KEY_AUTORENEW` stops a sensor from v0.17.0 at start. |
| `storage.outbox_persistent` | The outbox (results the platform has not accepted yet) is not on a volume. Recreating the container during an outage loses them. | Mount the data volume at `/var/lib/openctem` (or a volume on `SENSOR_OUTBOX_DIR` itself); Helm: `sensor.data.persistence.enabled: true`. |
| `tool.<name>.binary` | The scanner is not installed, or it is installed but does not start (the excerpt shows its output). | Use an image that ships it (the default image carries nuclei, subfinder, dnsx, naabu, httpx and katana; semgrep, betterleaks and trivy are in the `-full` image and the per-tool images, see the sensor repository's docs/PROFILES.md), and check that the local policy's `tools.allow` lists it. |
| `tools.available` `none` | No scanner is installed and allowed, so the sensor gets no scans. | Use an image that ships the scanners and check the local policy's `tools.allow`. The sensor offers every tool it finds; if `SENSOR_TOOLS` (Helm: `sensor.tools`) is set, it only narrows that set, so remove it. |
| `network.scan_proxy_inherit` `inherits_proxy` | `HTTPS_PROXY` and friends are set, so scanners send scan traffic through that proxy. | Say what you want: `SENSOR_SCAN_PROXY=direct`, or set it explicitly to keep the proxy. |
| `platform.tls` | `SSL_CERT_FILE`, `SSL_CERT_DIR` or `SENSOR_CA_CERT_FILE` points at a path the sensor cannot read, so TLS to the platform fails. | Mount the platform CA read-only at that path. |
| `runtime.oom_protect` `no_permission` | The sensor cannot ask the kernel to stop a scanner before itself under memory pressure. | Add the `SYS_RESOURCE` capability. |
| `runtime.sandbox_network` `userns_disabled_host` | The host kernel disables unprivileged user namespaces (`kernel.unprivileged_userns_clone=0` or `user.max_user_namespaces=0`); no container profile can allow them. The check's excerpt lists the values the sensor read. | On the host set `kernel.unprivileged_userns_clone=1` (or a positive `user.max_user_namespaces`) in `/etc/sysctl.d/` and run `sysctl --system`. Keep `kernel.apparmor_restrict_unprivileged_userns=1` and the container's `docker-default` AppArmor profile; never set the restriction to 0. If it still fails with both in place, give the sensor container an AppArmor profile that grants `userns`. A dedicated host or VM for the sensor is the cleanest option on a shared machine. |
| `runtime.sandbox_network` `userns_blocked` | The host allows user namespaces, but the container's seccomp profile refuses the namespaces per-task network confinement needs, so tools run unconfined and jobs that need confinement (a web scope) go to other sensors. | Run the sensor with its seccomp profile: the install commands download it from `/api/v1/sensors/install/seccomp-profile` and check its SHA-256 (Helm: `sensor.sandbox.seccompProfile: openctem`). |
| `runtime.sandbox_network` `userns_restricted` | The host's AppArmor restriction on unprivileged user namespaces (Ubuntu 23.10+) applies to the sensor. | Keep the restriction on and the runtime's default AppArmor profile (never `apparmor=unconfined`), or use an AppArmor profile that grants `userns`. Do not disable the restriction host-wide. |
| `runtime.sandbox_network` `off`, `sandbox_off` | `SENSOR_SANDBOX_NETWORK=off` or `SENSOR_SANDBOX=off` turns confinement off. | Remove the setting (the default is `auto`). |
| `runtime.control_dns` `cached_address`, `lookup_failed`, `recovered` | The platform host name does not resolve from the sensor (or did not for a while). With `cached_address` the sensor still reaches the platform at the address it last resolved (TLS still verifies the host name) until that address is older than `SENSOR_CONTROL_DNS_MAX_STALE` (default 24 h); with `lookup_failed` it cannot reach the platform, and the sensor detail shows "DNS failure" as the reason it went offline. Often an intrusive scan reached the DNS server (an IPS block, or the server knocked over). | Pin the platform host (compose `extra_hosts: ["platform.example.com:<address>"]`, a `hostAliases` entry on Kubernetes, `/etc/hosts` for a binary), check the resolver the sensor uses, and exclude the DNS servers, gateways, firewalls, the platform and the sensor host from intrusive scans. |
| `network.core_addresses` | Information: the sensor's resolvers, gateways, its own address (as the platform saw it) and the platform's addresses, named only when the local policy lets the sensor scan them. A new scan whose targets cover one of them shows a warning with an "Exclude these" action; it never blocks the scan. | Nothing to fix. `not_reported` means `SENSOR_NETWORK_REPORT=off`, so scans cannot warn. |
| `policy.local` `absent` | No local policy on the sensor host. | The network owner installs one (Helm: `sensor.localPolicy.enabled: true`). |
| `policy.template_keys` `missing` | The local policy allows custom templates but no signing key is set, so every custom template is refused. | Set `SENSOR_TEMPLATE_SIGNING_KEYS` to the tenant's template signing public key. |
| `lookup.asn_dataset` `dataset_stale` | The routing dataset the sensor uses to name the network (ASN) behind an address is old and could not be refreshed from its source (`iptoasn.com`); the cached copy is still used, so lookups work but can be out of date. | Allow outbound HTTPS from the sensor host to `iptoasn.com`, or set `SENSOR_ASN_DATASET_URL` to an internal mirror of `ip2asn-combined.tsv.gz`. |
| `config.tools_deprecated` | `SENSOR_TOOLS` (or `-tools`) only narrows the detected tools. | Remove it and list the allowed tools under `tools.allow` in the local policy. |
| `network.egress`, `network.dns_view`, `network.declared_vs_detected`, `network.dns_search` | What the sensor detected about its internet egress, DNS resolvers and routes. `network.egress` `unknown` and `network.declared_vs_detected` `unrouted` need a decision. | Declare the egress with `SENSOR_INTERNET` (`direct`, `proxy` or `none`); give the declared `SENSOR_REACH` networks a route, or correct the setting. |
| `storage.store_dir`, `storage.store_key`, `storage.store_disk`, `storage.store_persistent` | The sensor's local store: who can read the directory and the key file, free space, and whether it is on a volume. | `chmod 700` the directory and `chmod 600` the key file; free space; mount the data volume at `/var/lib/openctem`. |
| `runtime.isolation` `none_proven`, `platform.ca_pin_host`, `tools.adapter.<name>` | No isolation backend could confine a task; a pinned platform CA with a platform URL that is an IP address; an adapter that was refused. | Read the sensor message and tool output shown with the check. Use the platform's host name in `SENSOR_API_URL`. |
| `config.env_unknown`, `config.file_unknown_key` | A setting the sensor does not read (often a typo). | Rename it (the check suggests the closest name) or remove it. |
| `config.alias_deprecated`, `config.tool_retired` | An old name still works but is deprecated. | Use the new name the check gives. |

## Special cases

- **"Derived from the heartbeat."** The sensor is older than the release that
  sends a report. The platform shows what it can tell from the heartbeat
  (scanners reported as not installed, no scanner available, no local
  policy). Upgrade the sensor for the full checklist.
- **Stale.** The sensor's heartbeat no longer matches the last report it
  sent (`config_report_stale`): its configuration changed and the new report
  has not arrived, or it was downgraded. The platform asks the sensor for its
  report on the next heartbeat; restart the sensor if it stays stale.
- **Unknown checks.** A newer sensor may send checks this platform does not
  know yet. They are shown with their id and the sensor's own summary, and
  no fix; upgrade the platform for the explanation.
- **Secrets.** The checklist lists the settings the sensor declares and
  whether each is set and where it came from, never a value. The platform
  drops a value even if a sensor sends one.

## A check the platform does not know

"The platform does not know this check yet" means a sensor reported a check id (or a code) the platform catalog has no entry for: the sensor is newer than the platform, or the catalog missed a check. The data is still shown as the sensor sent it, without an explanation or fix.

To keep that from happening, the sensor and sdk-go each list every check they can report (`check-registry.json` in each repository's `testdata/`; each repository's tests fail when a check is not listed). `server/scripts/sync-sensor-checks.sh` copies both lists into `server/internal/app/sensor/testdata/sensor_checks.json` (the release train runs it), and `TestConfigCheckCatalog_CoversTheContractExactly` fails until `config_check_catalog.go` explains every id and code in them. For a new check: add its entries to the catalog (title, why, fix per install type, a docs anchor on the sensor troubleshooting page), then run the script.

Every title and explanation also needs its translation: the catalog gives each entry the keys `sensorCheck.<id>.<code>.title` and `.why` (the `*` of an id is written `any`), and the console shows the text from `web/src/lib/i18n/dictionaries/{en,vi}/sensorCheck.json`, falling back to the English the API sends. `TestConfigCheckCatalog_EveryTextIsTranslated` fails until both files hold every key (English equal to the catalog, Vietnamese with the same `{placeholders}`).
