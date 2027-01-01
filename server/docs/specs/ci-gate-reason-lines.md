# CI gate: which problems a verdict shows, and in which order

- Status: Building
- Design: [RFC-077](../rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md)

## Problem

A verdict lists at most 50 reasons, one per finding, by severity. One outdated
library can have more than 50 known vulnerabilities. It then takes every place,
and a vulnerability that the change adds to the code is in none of the three
places a developer reads: the job log, the comment and the run in the console.
It is solved when one library takes one line and nothing is left out silently.

## Requirements

- **R1.** Findings the change adds come before findings that were already there.
- **R2.** Within that, findings that block come before those that do not. Then:
  exposed secret, known exploited, code, infrastructure, library. Then the
  highest severity first.
- **R3.** The findings of one library at one installed version are one line: the
  library, its version, how many vulnerabilities, the worst severity and the
  version to move to. Without a fixed version the line says that it is not known.
- **R4.** The limit of 50 counts lines. A line that does not block never takes
  the place of one that does.
- **R5.** The verdict, the job log, the comment and the console say how many
  findings are not shown, how many of them block, and link to the list.
- **R6.** The counts of a verdict count findings, not lines.
- **R7.** Reopening after a decision, and the notice about a serious one, read
  every finding that blocked, also one that no line shows.
- **R8.** A verdict stored before this change is shown as before, and a run
  judged before it can still be judged again.
- **R9.** A line about a secret carries what it carried before. A public
  repository gets no library, version or title of an older problem, and cannot
  tell how many older libraries there are or how many older problems no line
  shows: one line per kind, and a number only while every finding is listed.
- **R10.** The CI runners in use print the new lines without an update.
- **R11.** One rule says whether a fix is known (`vulnerability.KnownFixes`), for
  the gate, the line, the finding page and the update advice. The versions come
  from the scanner, the CVE catalog or, without any, the upgrade advice.
- **R12.** The installed version or an older one is no fix. A version of another
  release line is one. A version that cannot be compared stays.
- **R13.** Where no fix is known a line says so in the run's record; the check,
  the comment and the job's `markdown` then give no fix sentence, never "no
  fix".
- **R14.** The check, the comment and the job's `markdown` name each problem
  in plain words: severity and title, the file and line, how to fix it and a
  link to the problem. A list, not a table. No rule names (except in an
  annotation), no score names.
- **R15.** "Must be fixed" holds the lines that fail the check and "Also new"
  the others; an empty group has no heading. The heading and the check's title
  count the lines that fail the check.
- **R16.** The fix comes from the finding's recommendation (cut at 300
  characters) or, for a library, the version to move to and the direct
  dependency it comes in through. It is read once per verdict, for the run's
  tenant.
- **R17.** A secret is named by its kind and place, with one fixed sentence on
  what to do. No title, rule, recommendation or fingerprint from the tool. A
  value that looks like a credential is hidden in every other line too.
- **R18.** Text from a tool or from the code cannot mention anybody, run a
  quick action, add a link, HTML or a hidden character. A link leads only to
  the installation's own address.
- **R19.** Every one of these texts is built from the verdict as the readers
  of the repository may see it (`cirun.publicVerdict`).

## Acceptance scenarios

1. **One library and one injection** (R1 to R4, R6)
   - Given a merge request with one token, 72 vulnerabilities of one library
     and one injection, and 56 older findings
   - When the gate judges it
   - Then the token, the injection and one line for the library are listed, in
     that order, and the counts are those of the findings
2. **More lines than the limit** (R4, R5)
   - Given 60 injections that block and 30 that the policy only comments on
   - When the gate judges them
   - Then 50 blocking ones are listed, and the verdict says that 40 are not
     shown and 10 of them block
3. **No fixed version** (R3)
4. **A decision on a finding no line shows** (R7)
   - Given 60 injections that block, all accepted later
   - When the run is judged again
   - Then the revision counts 60 decisions
5. **An old verdict** (R8): 54 blocking and 50 stored: the comment and the
   console say that 4 are not shown
6. **A public repository** (R9)
   - Given two pull requests that add the same library, one to a repository
     with 60 older problems and one to a repository with 90
   - When a stranger reads the comment and the job log
   - Then, but for the counts of the summary, both read the same
7. **Block only when a fix exists** (R11, R12, R13)
   - Given that setting and an upload with a library whose scanner names a newer
     version, or only an older one, or none
   - When the gate judges the run
   - Then the first fails it, and the other two are listed with "not known"

## Permissions and isolation

- No new route, permission or setting. The package and its fixed versions are
  read for findings of the run's tenant, from the shared catalog or the
  tenant's own rows only.
- A library name comes from a scanned file. It passes the same cleaning as a
  title: the comment escapes it, the runner removes control characters.

## Data

- Migration: none. The stored verdict gets optional fields.

## Out of scope

- Comments on the changed lines.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R6 | `TestReasonLinesOneLibraryDoesNotHideCode`, `TestReasonLinesOrder` |
| R3 | `TestReasonLinesLibraryFix` |
| R4, R5 | `TestReasonLinesCapSaysWhatIsMissing` |
| R5, R8 | `TestSummaryMarkdownSaysHowManyAreNotShown`, `TestSummaryMarkdownOldVerdict` |
| R7, R8 | `TestDecidedReadsEveryBlockingFinding` |
| R9 | `TestPublicVerdictLibraryLine`, `TestPublicVerdictTellsNothingMoreAboutOldFindings`, `TestPublicVerdictCountsNewFindingsNotShown` |
| R11, R12 | `TestKnownFixes`, `TestCIGateFixableOnly_ThroughIngest`, `TestBuildFinding_OlderVersionIsNoFix` |
| R11 | `TestOnlyOneReaderOfFixAvailable` |
| R13 | `TestCIGateFixableOnly_ThroughIngest` |
| Package and tenant | `TestRunFindingsPackage` |
| R14, R15 | `TestPlainWordsSayWhatWhereAndHow`, `TestPlainWordsDropTheOldTerms`, `TestPlainWordsTitlesAndWarn` |
| R16 | `TestAdviceIDs`, `TestAddFixAdvice`, `TestServiceAddsFixAdvice`, `TestCIRunFindingFixAdvice_TenantScoped_DB` |
| R17 | `TestPlainWordsNeverShowASecret`, `TestPlainWordsHideValuesAToolQuotes` |
| R18 | `TestPlainWordsHostileFix`, `TestCommentTextCannotMentionOrAct` |
| R19 | `TestPlainWordsKeepOldProblemsPrivate`, `TestPublicRepositoryPosts` |
