# Secret scanning

How a secret goes from a repository to a finding, and where the scanner's
name is decided. Decision record: [RFC-027](../rfcs/RFC-027-betterleaks-replaces-gitleaks.md).

```
repository ──► sensor: betterleaks dir <repo> --report-format json
                 │      (sdk-go pkg/scanners/betterleaks; v1.x only)
                 ▼
               parser: report → CTIS, tool.name = "betterleaks",
                 │      path made repo-relative, secret masked,
                 │      fingerprint "file:rule:line"
                 ▼
API ingest ──► tool.CanonicalName(report.tool.name)   ◄── old sensors say "gitleaks"
                 │
                 ▼
               finding fingerprint = sha256(asset_id ":" secret:path:rule:line:masked)
               upsert ON (tenant_id, fingerprint)  — tool_name kept from first writer
                 │
                 ▼
               full scan on the default branch:
               auto-resolve WHERE tool_name = 'betterleaks' AND scan_id <> this scan
```

## The scanner's name

There is one name, `betterleaks`, in the API's data and in every comparison.
Each side has exactly one place that knows the retired name `gitleaks`:

| Side | Function | Applied at |
|---|---|---|
| API | `pkg/domain/tool.CanonicalName`, `tool.SameTool` | `ingest.Service.Ingest` (all ingest paths), the v2 receiver (before the header digest), sensor-tool checks (`SensorDeclaresTool`, `sensorMayAutoResolveTool`), `suppression.Rule.SetToolName`, the raw-upload adapter registry |
| Sensor / SDK | `core.CanonicalScannerName` | command executor, custom-template validation and cache, the sensor's scanner factory, router and workspace confinement |

Stored configuration was migrated once (migration 000241). Nothing else
special-cases `gitleaks`.

## Why the tool name was migrated on findings

The finding fingerprint does not include the tool, but auto-resolve and
suppression match `tool_name` exactly, and an upsert never rewrites it.
Findings left as `gitleaks` would be updated by betterleaks scans and never
auto-resolved by them. Migration 000241 renames them, so they behave exactly
like findings betterleaks created.

## Report format

The parser reads the gitleaks/betterleaks v1 JSON array. A betterleaks v2
envelope (`{"schema_version": …}`) is refused with `ErrV2Report`. It is not
read as an empty report, because that would auto-resolve every secret.
The tool always runs without `--verbose`, which would print raw secrets into
the sensor log. `--redact` is not used either: it also redacts the report,
which would change masked values and fingerprints.

## Where the raw secret is masked

The raw secret must not reach any stored field, and the snippet is only one of them. A
scanner message, rule description or commit message can repeat it, and a
producer that masks only the snippet would leave it in the title. Masking
happens at three points, and each one is enough on its own:

1. **Converters** (`github.com/openctemio/ctis`, `RedactSecretFinding`): the
   SARIF converter and the gitleaks, betterleaks and trivy importers mask the
   secret, the match line and each secret-looking word of the match (8 or
   more characters with a letter and a digit, or 20 or more) in every plain
   string field of the finding. Nessus and Qualys mask the passwords, tokens
   and community strings that credential redaction found.
2. **Sensor runtime** (sdk-go `internal/toolrt`): every tool's output passes
   the output checks, and they apply the same rule to each finding.
3. **API ingest** (`internal/app/ingest/secret_redact.go`): `Ingest` and the
   result quarantine call `redactReportSecrets` before anything is stored,
   fingerprinted or logged.
   - A secret finding is one of type `secret`, or one whose tool is a secret scanner (the type `inferFindingType` gives it).
   - An unmasked snippet or `secret.masked_value` is taken for the raw secret and masked wherever any field repeats it.
   - A value that is already masked (asterisks, `REDACTED`) is kept, so a well-behaved producer's findings are stored unchanged and their identity does not move.

The masked form shows at most the first 4 characters of a secret of 16 or
more characters, and never more than a quarter of it. A shorter secret
becomes `REDACTED`.

### What a secret finding stores and shows

- **Preview** (`type_details.secret.masked_preview`, `secret_masked_value` in the
  finding response). A preview the producer made (one `…`, at most 8 visible
  characters, a public type prefix such as `AKIA` or `ghp_` not counted against
  a quarter of the secret's length) is kept as sent. A value that hides
  everything (`REDACTED`, `[hidden]`, only mask characters) has no preview, and
  is never shortened to `RE…ED`. A value that looks raw is cut to at most the
  first and last 4 characters, never more than a quarter of it at each end.
  Because the CTIS redaction would turn a producer preview into `REDACTED`,
  ingest holds a valid preview out of that walk and puts it back.
- **Match and lines around it.** Ingest hides every secret in both with
  `ctis.SecretLines`: the value goes, its name and the other lines stay, a key
  body becomes `[hidden, 24 lines]`, and a line in doubt becomes
  `[line hidden]`. A match that still holds a secret-looking word (8 or more
  characters with a letter and a digit, or 20 or more, not masked) is replaced
  by `[redacted secret]`. Nothing about the content is logged.
  A random value without a name, a plain word, or something that reads as a
  variable may stay visible in the lines around a secret; the figures are in
  the [specification](../specs/secret-finding-lines.md).
- **How the lines were read** (`secret_facts.lines` in the finding response):
  `around`, `whole_file`, `off`, `not_in_files` or `unreadable`. Lines over
  8 KiB, or past 4 MiB in one report, are left out and the state is
  `unreadable`.
- **Facts** (`secret_facts`): the length ("under 16 characters" for a shorter
  one), the lines of a key, a passphrase, a placeholder. They help a reader and
  decide nothing.
- **Switching the lines off** is done where the code is:
  `OPENCTEM_CODE_SNIPPETS=false` in a CI job, `SENSOR_CODE_SNIPPETS=false` on a
  sensor. The platform cannot switch them on again.
- **A later scan fills what is missing.** A stored preview that is empty or
  `RE…ED` is replaced by the first usable preview a later scan reports (the
  batch enrichment writes the secret's `type_details`); a usable one stays.
- **One scan, one picture.** Match, lines, position, commit and facts are
  replaced together, by the finding's own tool. A sensor or CI job too old to
  say how it read the lines never replaces lines that are stored.
- **Ways out.** The AI prompts, the assistant, the finding export (NDJSON),
  tickets, notifications and logs leave out the match and the lines of a secret
  finding. `tests/unit/secret_code_exits_test.go` lists every file that reads
  the code of a finding; a new one fails the test.

`tests/integration/ingest_secret_redaction_test.go` ingests one applied
report and one quarantined report. It then checks that no column of any
tenant table holds the raw secret.
