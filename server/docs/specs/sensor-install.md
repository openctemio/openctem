# Add a sensor with one command

- Status: Building
- Design: [RFC-052, sensor pairing and authorization](../rfcs/RFC-052-sensor-pairing-and-authorization.md)

## Problem

Adding a sensor asked questions first (what it scans, where it runs), then showed a long commented command. The approval
asked for networks, scope and trust as well. Solved when a person copies one line, runs it on the host, enters the code the
host shows, picks the fingerprint and has an online sensor, and when every failure says in one sentence what to do.

## Requirements

The command
- **R1.** Add sensor shows the Docker command at once, with no question before it and without creating a code. "Show every
  step" sits beside it. "Other ways" holds Compose, Kubernetes, Linux service, several on one host and, where the
  organization allows it, the API key install.
- **R2.** The command holds no secret, works for any number of hosts, and names the image by tag and digest.
- **R3.** Its join value names the organization in clear text and carries the platform pairing key, the job-signing root and
  the private CA fingerprints that exist. The sensor checks each before it saves an identity.
- **R4.** A damaged join value, one the sensor cannot fully understand where it must, or one that contradicts another setting
  stops the sensor with one sentence. It is never partly used.
- **R20.** The page says in one plain sentence that the command's output runs on the host with Docker rights.
- **R21.** An administrator can turn the short command off for the organization; every step is then shown. On by default.

On the host
- **R5.** Checks run in a short-lived container before anything is installed. If one fails, the host is unchanged.
- **R6.** A script cut off in transit runs nothing. It runs no `sudo` and uses no Docker socket.
- **R24.** The script asks once whether this host may scan private networks. Only the host's terminal answers: no flag,
  variable, template or join value does, and input typed before the question does not count. Enter, `y` or `yes` is yes.
  Without a terminal nothing is asked and private networks stay off. A file that is already there is not asked about. A
  file the run wrote is removed when the install fails or the file would not count (R16).
- **R7.** The container is read-only, has no capabilities and no new privileges, runs under the image's own seccomp profile
  and keeps its data in one named volume.
- **R8.** A host that refuses the profile still gets a sensor; jobs that need network confinement go elsewhere.
- **R9.** A sensor that is already there is not touched; the message says how to see its code and how to start clean.
- **R22.** If the disk is full or the volume cannot be written, what this run made is removed, and nothing else.
- **R23.** After a restart during the wait there is one container, which continues its request or opens a new one.

Approval
- **R10.** Only the organization the sensor named can find, approve or reject the request.
- **R11.** Approving a scanning sensor asks for the fingerprint, the name and a re-verification, and nothing else. It says that
  the sensor starts with passive work only. Any other product also gets "More options", closed by default, because it needs
  its role. A re-pair keeps its own screen.
- **R12.** The sensor starts New. Allowing active scanning is a separate, audited act. The approval's re-verification opens the
  normal 10-minute window; the approval's audit entry says so.
- **R13.** The review warns when the host runs a release below the platform's minimum.

After connecting
- **R14.** Networks, scope and trust are set from the readiness list, each with its own permission.
- **R15.** Scanning private networks needs the host's owner: a yes at install (R24), or `sudo touch /etc/openctem/allow-private`
  later. The sensor follows the file at once, both ways. `SENSOR_ALLOW_PRIVATE_TARGETS` keeps working and an explicit `0` wins. Where the
  sensor does not see the host's file (Compose, the multi-sensor kit, Kubernetes, Helm), the readiness list gives that
  setting instead.
- **R16.** The file counts only when root owns it and its directory and nobody else can write to them.
- **R17.** The readiness list shows what a sensor without a local policy reports about private networks. Before the first heartbeat it asks for nothing on the host: those items wait for the first report.

Compatibility
- **R18.** Pairing codes, enrollment tokens, API keys and paired sensors keep working.
- **R19.** The short command appears only when the platform installs sensor v0.45.0 or later with an image digest. Otherwise Add
  sensor starts from a pairing code.

## Acceptance scenarios

1. **New sensor** (R1, R2, R7, R11): given an administrator and a Docker host, when they run the copied line, enter the code and
   pick the fingerprint, then the sensor is online in their organization, level New, in one locked-down container.
2. **Failed check** (R5): given a closed port, a wrong clock or another certificate, when the line runs, then one sentence says what
   to do and no container or volume exists.
3. **Another organization** (R10): given a request for organization A, when an administrator of B enters its code, then the answer is
   "not found" and A's audit log records it.
4. **Another platform** (R3): given a platform with another key, when the sensor pairs, then it saves nothing and says so.
5. **Private networks** (R24): given a terminal, when the owner presses Enter at the question, then the sensor may scan
   private networks; given no terminal, then the file is not written and the script prints the command that writes it.
6. **Restart while waiting** (R23): given a waiting sensor, when its container restarts, then the same request continues.
7. **Short command off** (R21): given the organization turned it off, then neither the page nor the API gives it.
8. **Older sensor release** (R19): given the platform installs v0.44, then Add sensor works with a pairing code as before.

## Permissions and isolation

- Who: `sensors:pair` for the commands and the code, `sensors:approve` to approve, `sensors:grant:widen` for active scanning,
  `sensors:grant:narrow` to turn the short command off and `sensors:grant:widen` with step-up to turn it on.
- Another organization: "not found" for lookup, approval and rejection. The organization in the join value comes from the session.
- Abuse: a link or code sent by someone else (warning, host name and addresses on the review, fingerprint, re-verification, level
  New); a reused command (it opens a request, nothing more); a machine in the middle (keys pinned before the first contact).
- Audit: pairing, refusals, trust and the change of the short command setting.

## Data

- Migration: `20261223021501` adds `tenants.sensor_short_install_off`, a constant default, no table rewrite.
- Existing data: unchanged.

## Interface

`GET /api/v1/sensors/install-templates` answers `join` and `command`. `PUT /api/v1/sensors/identity-policy` takes
`short_install_allowed` (default true). The sensor image has `install <url> [--join] [--proxy] [--name] [--image]`.

## Out of scope

- Podman and rootless Docker with the short command: it points to "Show every step".

## Open questions

| Question | Answer |
|---|---|
| May a waiting sensor appear in the console without its code? | No: anyone with the public join value could put a request there. |
| When do console-made codes go? | Decided after two releases. |

## Tests

| Requirement | Test |
|---|---|
| R1, R11, R20 | web `sensor-short-install.test.tsx`, `sensor-pairing-steps.test.tsx` |
| R2, R3, R19 | `handler` TestInstallTemplates_ShortCommand, _NoShortCommand; `pairing` TestJoin_*, TestVectors |
| R4 to R9, R15, R16, R22 to R24 | sensor and sdk-go repositories |
| R10 | `sensorpairing` org_binding_db_test.go |
| R12 | `tests/unit` TestVerifySessionStepUp_*; `sensorpairing` approval_context_db_test.go, approve_setup_db_test.go |
| R13 | `sensorpairing` TestPairingView_OldSensorVersion_DB |
| R14, R17 | `sensor` TestBuildReadiness_* |
| R18 | `sensorpairing` one_path_db_test.go; `routes` SensorPairing tests |
| R21 | `routes` TestSensitiveActionRefusals_ShortInstallPolicy_DB; web `sensor-short-install-policy-switch.test.tsx` |
