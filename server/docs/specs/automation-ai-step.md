# Automations that ask the AI

An automation can ask the AI about a finding (`trigger_ai_triage`) and can start when
an AI run ends (`ai_triage_completed`, `ai_triage_failed`). This page says who asked,
which automation starts afterwards, how often, and with whose rights.

## Rules

- **R1. A run knows which step asked for it.** The run, the automation, the step, the
  chain depth and the automations that ran earlier in the chain are kept with the AI run, also while the request waits for room in the
  queue. The event of the finished or failed run carries them.
- **R2. No automation starts itself, and no two of them build a circle.** The end of a run never starts the automation that
  asked for it, and starts nothing beyond a chain depth of 3. Another automation starts as
  usual; if it asks the AI too, only with `allow_automation_triggers`. An event whose
  cause is there and cannot be read starts nothing.
  An automation that asks the AI runs at most once in a chain, however many others are in
  between, whatever event would start it, and also with `allow_automation_triggers`.
  An automation that starts when an AI run ends and asks the AI again is refused when it
  is saved, gets a changed step, is switched on, published or rolled back to
  (`AI_ASKS_ITSELF`), and the check before going live names it. A stored one stays:
  it can be read, repaired, switched off and deleted, and its own runs do not start it.
- **R3. Three times a day.** Automations together ask about one finding at most 3 times a
  day (UTC), however those runs ended. A request that joins a waiting run does not count.
  At the limit the step does nothing and says why (`held:ai_daily_limit`); the run does not
  fail. A person can always ask, and automatic triage of new findings is not counted.
- **R4. With the rights of its person.** Who builds or publishes the step needs both permissions too. The step acts as the owner of the automation, or as
  the person who started it by hand. That person needs `findings:write` and
  `ai_triage:trigger`, the finding in their data scope and its campaign open to them: when
  the step asks, right before the call, and when the result is used. Not then: the step is
  refused, the run ends (`requester_gone`), or the result stays a suggestion
  (`requester_rights`). Rights that cannot be read never count as given. A colleague who
  waits for the same run keeps it alive with their own rights.
  Nobody else's rights are ever used instead.
- **R5. Somebody hears about it.** The first time an event run is refused a step because
  of the owner (none, not an active member, or without the permission), every administrator
  gets one notice with the permission that is missing. The next one comes only after the
  owner could run every step again, or changed. A finding outside the owner's scope, a
  simulated run and a run by hand give no notice. The page of a live automation names the
  step, the reason and who can fix it. This holds for every kind of step. Removing a member pauses their automations at once. An
  automation whose last 20 runs failed is paused, and every administrator gets a notice.

## Existing automations

| Case | What happens |
|---|---|
| The owner is an active member with both permissions | nothing changes |
| The owner may not ask the AI | the step is refused, the administrators are told at the first refused run and the page says why; after 20 failed runs in a row the automation is paused. An administrator gives the owner the permission, or a person who has it switches the automation off and on and owns it from then on |
| The owner has left | paused already when they were removed; an administrator hands it over |
| It starts when an AI run ends and asks again | one question for each run somebody else asked for, none for its own |

The server counts the automations of the second row at every start, so right after an
upgrade, and logs the number if there are any; `server doctor` reports the same number
("Automations that ask the AI"), and so does the console's overview. A number of the whole installation, no names.

## Threats

| Threat | Answer |
|---|---|
| Automations spend the AI budget in a circle, also while a provider fails | R1, R2, R3; failed runs count |
| A member uses an automation to ask with rights they lost | R4, checked three times |
| The reason on the page tells a colleague what the owner may not do | only people who may read automations of this organization see it, and it names a permission, no other data |
| The count or the mark crosses organizations | the count returns only a number, to the operator; the mark is written by organization and id |
| The cause names an automation of another organization | it is written by the server only and only stops automations; the ones that start are read by the organization of the run |

## Tests

R1: `TestQueueWorker_EventsCarryTheCause`, `TestAIQueue_AutomaticRunsNameTheirPerson`,
`TestAITriageEvent_CauseOfTheRun`. R2: `TestAITriageEvent_WhoAsked`,
`TestAITriageEvent_TwoRulesCannotAskInACircle`,
`TestAutomationCause_KeepsTheChain`, `TestValidateNoAICircle`, `TestWorkflow_AIAsksItself`. R3:
`TestAIQueue_AutomationsAskThreeTimesADay`, `TestAutomationAsks_MarkedUntilThereIsRoom`,
`TestExecutor_AIStepHeldByTheDailyLimit`. R4: `TestAutomationAsks_WithTheRightsOfItsPerson`,
`TestQueueWorker_ThePersonOfAnAutomationLeft`, `TestAutomationAsks_RightsWhenTheResultIsUsed`.
`TestWorkflowActionAuthz_AIStepNeedsBoth`.
R5: `TestFinalizeRun_TellsOfTheFirstRefusal`, `TestFinalizeRun_TellsTheAdministrators`,
`TestWorkflowOwnerMayNotAskTheAI_DB` (page, count, notice, repair, new owner), the doctor's
`TestBundle_SeededInstallationLeaksNothing`.
