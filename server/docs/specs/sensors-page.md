# The Sensors page

One list of the organization's own sensors that answers three questions in
this order: can my zones be scanned, which sensor needs me, and what do I do.

## Display state

The server reduces the exact state of a sensor (`state`) to a display state
and at most one reason. Every screen, the API and the assistant tools use the
same two fields; `state` stays in the API and as a filter.

| `display_state` | Means |
|---|---|
| `working` | Nothing to do. A CI sensor between runs is here (`ci_idle`). |
| `needs_attention` | It is connected and something needs fixing. |
| `offline` | No signal, or never connected past the first minutes. |
| `paused` | A person paused or disabled it, here or on its host. It says until when; a pause whose end time has passed (database clock) no longer counts. |
| `connecting` | Added moments ago and not heard yet. |
| `removed` | Its access is revoked. |

`top_reason` is a health reason code or one of `ci_idle`, `heartbeat_stale`,
`overloaded` (ten minutes or more), `paused_on_host`, `no_local_policy` and
`never_connected`. It is empty when the state says it all. The order of the
reasons is in `server/pkg/domain/sensor/display_state.go`; a test fails when a
new health reason has no place in it. Every reason has words and a fix in each
language of the console; another test reads the server list.

A removed sensor is in no state count of the list summary, and a paused one
is neither counted as able to take jobs nor as needing attention. A zone
whose assigned sensors are paused says that they are paused and that its
jobs wait (`paused_sensors` in the zone coverage).

Against a server without these fields the console shows the exact state with
its own name.

## Can it scan

`can_scan` on a sensor says whether it takes and runs a scan now. It is false
when the sensor takes no jobs (offline, stale, paused, revoked, CI only), its
identity is cloned, its storage is full, the host's kill switch is on, a
required local policy is missing, or its access allows no active scan of a
target (no scan job type, passive tier only, which includes trust level New,
or no target network). The server decides; the console does not repeat the
rule. The page's sentence about zones counts only sensors with `can_scan`.

## The list

- Title, then one sentence: all is well, or which zones cannot be scanned, how
  many sensors are offline or need attention, and one button. There is no
  other notice on the page. A new sensor version is not a warning: a link
  above the list filters to the sensors that have one.
- If the list cannot be loaded the page says so and does not say all is well.
- Order: offline, needs attention, then the rest by name. Two rows in the same
  state do not change places on a refresh.
- Columns: Sensor (address under the name), Zone, Status, Version, Jobs, menu.
  Host, tools, local policy, content, role, CPU and memory are under
  "Columns".
- In view: search, Status, Zone. Everything else is under "More filters". The
  `health` and `zone` query parameters keep a filtered page linkable; older
  parameters work as before.
- The "..." at the end of the toolbar holds select (phone), refresh, content
  refresh, CSV export and grouping.

## One sensor

The drawer of a sensor has the name, the address and zone, Edit and the "..."
menu, then one sentence about its state, then four tabs.

- The sentence says the problem in the state's words. A free sensor says when
  its last job ended; an offline one says which sensor covers its zone, or
  that none does.
- Overview: for an offline sensor, constant commands to start it and read its
  log, and a note for the host owner that holds the name, the address and
  those commands only. For a key used by two hosts, one question before
  pairing again. Then the problems with their fix, the checks that passed
  (one line), the connection facts, and closed boxes for tools, scanner
  content, host load, protection on the host, setup checks and activity.
- Jobs: the numbers of the sensor and its jobs.
- What it may scan: readiness, the access grant and the zones.
- Technical: tags, closed boxes for the install command, the manifest and the
  tool settings, then keys, control channel, network path and identity.

A paused sensor's sentence says until when, by whom and why, and the "..."
menu offers Resume. A removed sensor is read only: no Edit, no problems to
fix, no install command and no setting to change; the menu offers only
"Delete for good".

A button the person may not use is not shown.

## Assistant tool

`list_sensors` returns `state`, `display_state`, `top_reason`, the messages of
the health reasons (what to do) and the zones of each sensor with their
address ranges. It changes nothing. It returns only sensors of the caller's
organization and needs the same permission as the page.
