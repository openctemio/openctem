# Priorities count an asset that was reached from the internet

- Status: Building
- Design: none

## Problem

An asset is internet-facing when its exposure is public or a source reached it from the internet. Lists,
filters, the page of a finding and the AI use this rule. The priority class used only the first half, so a
finding could read "reachable from the internet" and still be ranked as not reachable. Solved when the class
follows the same rule, and the change of rule is fair to the people who get the work.

## Requirements

- **R1.** A finding on an internet-facing asset is reachable for its priority class, whatever the exposure says.
  Attack paths and threat paths count as before. A class can only become more urgent by this rule.
- **R2.** When only the second half of the rule decides, the reason of the class says so in words.
- **R3.** An asset that is reached, or no longer reached, from the internet has its open findings ranked again
  at once, like any other input of the class.
- **R4.** This is version 3 of the priority model. Every open finding is ranked again once, in the background.
  Closed findings, classes set by hand and past reports do not change.
- **R5.** A finding that has a due date keeps the earlier of that date and the day of the change plus the days
  of its new class. A due date that has passed stays.
- **R6.** A finding that was recorded before the change and has no due date gets one counted from the day of the
  change, not from its first detection, so a new model never hands out a date that has passed. The known
  exploited cap counts from the same day. A finding recorded after the change counts from its detection, as before.
- **R7.** A new model sends one summary per organization and no message per finding, moves to P0 included.
  A summary with a new P0 is critical, says in its title how many findings became P0, and links to the list of
  exactly those findings, whatever their state is by the time it is opened, compliance findings included. It is sent when every open finding of the organization has been
  ranked by the new model, or one hour after the last one when some cannot be ranked. When more findings move
  after it, one second summary follows, with the new totals. It is the last: from then on a finding that becomes
  P0 sends its own message like on any day, so a finding that is never ranked cannot keep the change open.
- **R8.** An asset that waited in the queue for another reason when the model changed is part of the change:
  R5 to R7 hold for it too. A finding that becomes P0 for any other reason keeps its own message.
- **R9.** The upgrade says before it changes anything how many open findings will move from which class to
  which, in how many organizations. It reads only, names nobody, has a time limit, and never stops the
  upgrade: when it cannot count, it says that.
- **R10.** The risk scoring settings page shows an administrator what the last change of the model did: when, how
  many findings moved up, to P0 and down, how many due dates moved, and the assets that caused it, most urgent first,
  then most findings. It stands last on the page, also while it runs, and the summary of R7 says where it is. The
  figures stand side by side, each with its label, and the assets in a table over the width of the section: class,
  asset, open findings and the exposure the asset has on record. The first five show, "See all" opens the asset list
  with the same condition. The number of new P0 links to the list of R7, each asset to its page and its findings. The moves are counted for the whole organization; an asset outside the reader's data scope is neither
  named nor counted. A reader who does not see every asset reads that the totals are the organization's and the list
  is theirs, and gets no count of all assets; nobody else reads these words.

## Acceptance scenarios

1. **Reached, marked private** (R1, R2): critical finding, private asset with the reached flag. P1, and the
   reason adds "the asset was reached from the internet". Without the flag it stays P2.
2. **Known exploited, reached** (R1): P0. The same finding with a tested control goes one level lower, as before.
3. **Flag changes** (R3): setting or clearing the flag queues the asset; writing the same value does not.
4. **Due date ahead** (R5): 20 days left, moves to P1 (5 days): due in 5 days. 3 days left: stays.
5. **No due date, detected 60 days ago** (R6): moves to P1 by the new model: due 5 days from now. The same finding
   in a run that is not a model change: counted from detection. Recorded after the change: from detection.
6. **200 findings become P0** (R7): one message, critical, with the number 200, and its link lists these 200 only.
   A finding that becomes P0 the next day for another reason sends its own message and is not in that list.
7. **Two workers, or a queue that was not empty** (R7, R8): still one message, with all counts.
8. **An asset that cannot be ranked** (R7): the summary goes out after an hour. Five findings become P0, each more
   than an hour after the one before: two summaries, then three single messages. None is without a message.
9. **Old schema, no rights or timeout** (R9): the upgrade says that it could not count and goes on.
10. **Reader with a narrow scope, reader of another organization** (R10): only their assets, with the words that
    explain the difference to the totals; nothing.
11. **200 assets, one with a very long name** (R10): five rows and "See all 200 assets". The finding count of
    every row stays inside the page at 390 and 1440 pixels.

## Test map

| Requirement | Test |
|---|---|
| R1, R2 | `TestClassify_ReachedFromInternet` |
| R3 | `TestPriorityQueue_InternetFlagQueuesAsset` |
| R4, R8 | `TestScoringModelChange_ClaimMarksOldFindings` |
| R5, R6 | `TestApplyBatch_ModelChange` |
| R7 | `TestModelChange_OneSummary`, `TestScoringModelChange_200NewP0`, `TestScoringModelChange_SummariesEnd`, `TestScoringSummary_TitleAndLink`, `TestScoringModelChange_SummaryWaitsForAll` |
| R9 | `TestUpgradeNotice` |
| R10 | `TestScoringChangeAssets`, `TestCrossOrg_LastModelChange`, `TestGetLastModelChange_Response`, `last-model-change-section.test.tsx`, `75b-layout-breaks-settings.spec.ts` |

## Not in this change

A preview period before the new model applies. The grade of the attack surface.
