# Copy: words, budgets and vocabulary

The source for how the console words things. Section 10 of
[`ui-style-contract.md`](../ui-style-contract.md) ("Words and decoration")
holds the rules; this page holds the tables they point to. The copy check
(`scripts/check-copy.mjs`) runs on every added or changed English string.
Old strings that break a rule are counted in `scripts/copy-debt.json`. A pull
request fails for the rise it makes itself; a rise develop already has is only
printed as a note.

## Word budgets

Counted in English words, a placeholder (`{name}`, a plural) as one word.
Vietnamese is checked in characters: at most 1.4 times the English length, and
32 characters on a button or tab.

| Text                                            | Key ends with                                       | Budget                                   |
| ----------------------------------------------- | --------------------------------------------------- | ---------------------------------------- |
| Button, menu item, tab                          | `Button`, `Cta`, under `tabs.`                      | 3 words, 24 characters                   |
| Field label, column header, nav row, page title | `label`, `Label`, `column`, `heading`, `page.title` | 4 words                                  |
| Other title (section, card)                     | `title`, `Title`                                    | 6 words; a question or an error title 10 |
| Page description                                | `page.description`, `pageDescription`               | 1 sentence, 12 words                     |
| Hint under a control                            | `hint`, `Hint`, `help`, `Help`                      | 1 sentence, 15 words                     |
| Dialog or section description                   | `description`, `desc`, `Desc`, `subtitle`           | 1 sentence, 20 words                     |
| Destructive dialog                              | the description + `consequences`                    | up to 3 consequences of 8 words          |
| Empty state                                     | `emptyTitle` / `emptyDescription`, `empty.*`        | title 6 words, one line of 15            |
| Toast                                           | under `toast.`, `...Toast`                          | 6 words; an error toast 12               |
| Tooltip (`HintText`)                            | any                                                 | 40 words                                 |
| Anything else                                   | any                                                 | 40 words                                 |

Longer text goes to the documentation behind `LearnMoreLink`
(`src/components/learn-more-link.tsx`, targets from `src/lib/docs-links.ts`
only, once per section or dialog, at the end of its text), or up to 40 words
into a `HintText` tooltip. A fact a person must read before agreeing (what
data leaves, what an app may see) stays on the screen in a disclosure.

## Vocabulary

| Meaning                                                 | Say                              | Do not say                                    |
| ------------------------------------------------------- | -------------------------------- | --------------------------------------------- |
| A setting is in force                                   | On                               | Enabled, Active (for a setting)               |
| A setting is not in force                               | Off                              | Disabled, Inactive                            |
| Something that runs (a schedule, a rule, an automation) | Active / Paused / Removed        | Live, Running (as a state), Inactive          |
| Something connected (a sensor, an integration)          | Online / Offline                 | Connected / Live (as a state)                 |
| Put something into a list or group                      | Add                              | Create, New (except the header's main button) |
| Gone for good                                           | Delete                           | Remove, Discard                               |
| Taken out of a list or group; the thing stays           | Remove                           | Delete                                        |
| A credential stops working                              | Revoke                           | Delete, Remove                                |
| Stop for now / start again                              | Pause / Resume                   | Disable / Enable                              |
| An error                                                | Could not ...                    | Failed to ..., Unable to ..., Error: ...      |
| Progress                                                | Saving… (the ellipsis character) | Saving...                                     |

Toasts are past tense with no adverb ("Saved", "Invitation sent"); no toast
when the change is already on screen. Errors that block a form stay next to
the form.

## Marks instead of sentences

- **Audited.** A dialog for an audited action sets `ConfirmDialog audited`:
  the mark shows "Audited" and its tooltip the details. Pass a string to say
  what else happens ("Other administrators are e-mailed"). Do not write "This
  is recorded in the audit log" in the description.
- **Re-verification.** The verify-it's-you step explains itself when it
  opens. Do not write "You will be asked to verify it's you" before it.
- **Defaults.** A control shows its default value: no "by default", "Off by
  default" or "(default)" in its label or hint.

## Product terms (allowed)

Terms an analyst already uses, kept as they are: asset, finding,
vulnerability, CVE, CWE, KEV, EPSS, CVSS, scope, exclusion, scan, sensor,
scanner, remediation, exception, SLA, pentest, campaign, retest, attack path,
exposure, crown jewel, threat intel, indicator (IOC on first use in a
description), SBOM, secret, SSO, SAML, OIDC, SCIM, two-factor, API key.

## Jargon (refused in titles, labels and buttons)

posture, lever, enrichment, disposition, dispositioned, operationalize,
synergy, holistic, ingestion. Plain words instead: "Health", "Top actions",
"Extra details", "Decision", "Import".
