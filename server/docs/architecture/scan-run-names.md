# Target names in scans and runs

A scan and its runs can be read with `scans:read` in the whole organization. A person with a limited
data scope is shown only the target names the inventory shows them. The scan, the run and every
count stay visible, so progress and coverage remain understandable.

Status: built.

## The rule

`handler.ReaderNames` is the one filter of all reads below. A name is shown when it is an asset in
the reader's data scope; a target typed as a URL or `host:port` counts as its host. Anything else,
such as a typed name that is no asset, a range or a wildcard, is not shown. People without a limit,
and administrators, see everything. An API key counts as the person it belongs to; a key that belongs
to nobody is shown no names.

| Read | A reader with a limited scope gets |
|---|---|
| Scan list, scan, export | The targets in their scope; `targets_hidden` counts the rest. Targets of the scans they own stay visible: acting on them was allowed when they were saved. |
| Run list, a scan's own runs | No target names; the counts stay. |
| Run, tasks | The names in their scope; `names_hidden` counts the rest. |
| Run log | The host rows in their scope; `hosts_total` counts all, `names_hidden` those left out of the page. |
| Answer of "Run now", also when repeated with the same `Idempotency-Key` | As for a run. The kept answer is complete; each time it is given out it is limited to what the person may see at that moment. |
| Lookup | An answer for a host or address in their scope, without the names of other hosts at that address; for any other subject always `not_recorded` with `limited`. |
| Preview of a scan of asset groups (`POST /scan-zones/preview`, `POST /scans/workflow-preview`) | What they typed and the group members in their scope; `names_hidden` counts the rest. Warnings are left out and an error is shown by its code unless every asset of the groups is in their scope. |
| Approval of a scan | The targets in their scope, also in the list of changes; `names_hidden` counts the rest. |
| The rule that chooses assets, in a scan, export, run or approval | Every condition; the value of a `name`, `domain` or `ip` condition only when all of it is in their scope, else `value_hidden`. The matched, archived and withheld counts stay. |
| Error messages, warnings, timeline messages | Only when every target of the run is in their scope, else empty with `text_hidden`. |
| Task log | Whole, when every target of the task is in their scope, else closed with `closed_reason: targets_outside_scope`. |
| Commands (`GET /commands`) | The tool and the targets in their scope; `names_hidden` counts the rest. Settings, result and error only when every target of the command is in their scope, else `text_hidden`. The copy of the run's context is always left out. A command that works on no target (health check, content refresh, cancel) stays whole. |
| Log of a command (`GET /commands/{id}/logs`) | As the task log. |
| A sensor's timeline | Every job with its state; the error text is left out (`text_hidden`). |

A command about a finding (a retest, a validation, an AI analysis) follows the finding instead: who may
open the finding sees the command, anyone else gets it without its content.

Known limit: the name and the description of a scan are shown to everyone who may read the scan, also when
the person who typed them wrote a target into them. Names the platform gives contain no target.

Free text can name anything, so it is never filtered: it opens as a whole or not at all. A run
without recorded targets, or with more than 10000, stays closed.

Changing somebody else's scan never removes targets the person was not shown: they are kept when the
visible ones are saved. A refusal about somebody else's scan carries its code and a fixed text, not
the names. A rule with a value left out is refused when it is sent back or imported.

A clone belongs to whoever makes it, and owners see the names in their scans. So a scan with a target or
a rule value the person was not shown cannot be cloned by them (`403 SCAN_CLONE_NAMES_HIDDEN`), and
nothing is written.

## Cost

The scope is resolved once per request, and not at all for an administrator. For a limited reader
one query checks all names of the page (`AssetNamesInScope`, by `(tenant_id, name)`); a run, its
tasks and a task log need one more for the run's targets. The number of queries does not depend on
the number of rows or targets. If the check fails, nothing is
named or the read fails.
