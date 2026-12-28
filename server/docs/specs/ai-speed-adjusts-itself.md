# The speed of an AI connection adjusts itself

- Status: Agreed (24 December 2026)
- Design: [ai-triage.md, Capacity](../architecture/ai-triage.md)
- Builds on: [ai-local-model.md](ai-local-model.md), [ai-work-queue.md](ai-work-queue.md)

## Problem

"Requests at the same time" and "Requests a minute" have defaults that are right for no server: 2 at a time and 20 a
minute make 13,000 findings take 11 hours, however fast the model is. The person who connects a model does not know the
better number, but the product can measure it.

Solved when empty fields mean "as fast as the model answers", and a number somebody entered is still never passed.

## Requirements

- **R1.** A number a person chose, in a form or in the environment, is a hard limit. Nothing here changes it.
- **R2.** Without one, a connection starts with 2 requests at the same time (a server at an own address) or 5 (a hosted
  provider) and tries more while work waits: 4, 6, 10, at most **16**. That ceiling holds for all API processes and all
  organizations together.
- **R3.** More is kept only when it brings more: 20 answers with work waiting are timed before and after. When the time
  gained is less than half of what the extra requests could bring, the number goes back, and is tried again after 10
  minutes. A server that queues questions inside itself is so not asked for more than it does at once.
- **R4.** An answer that is too late, or a refusal for overload, halves the number at once, as before. One late answer
  does not count while the requests beside it were answered in half of that time on average: then it is this one
  question, and a model with too much to do is slow for all. After each 20 answers it is one more, up to the number it had
  before, so that a short refusal costs minutes and not the night; after a try, up to the number before the try. A second
  cut within 20 minutes says that this number was too high: then it grows back only to the start. The next try for
  more than it had comes 10 minutes later. When that try ends with a late answer or a refusal too, the wait doubles, up to 2 hours; a
  try that helps begins anew with 10 minutes. While a
  connection is held after a failure, one call at a time tries it. When that call fails too, nothing is halved, also for
  a chosen number: it was alone and says nothing about how many at once are too many.
- **R5.** From three requests at the same time on, one stays free for people who wait for an answer, also while the
  number is found.
- **R6.** At a server of one's own the default number of requests a minute does not apply to the queue: there the
  organizations take turns, so none waits longer because another has more work. Calls outside the queue keep the default,
  each organization its own, so that one cannot take the server. Hosted providers keep the default for everything: it
  bounds what they cost.
- **R7.** The forms say that an empty field finds the number itself. Nobody has to know one.

## Acceptance scenarios

1. **Chosen** (R1). 3 places chosen, always work waiting, fast answers: never more than 3. A chosen minute limit, from
   the form or the environment, holds the queue back at a server of one's own.
2. **Grows** (R2, R3). A server that does more at once gets 4, 6, 10, then 16, and never more.
3. **Does not help** (R3). A server with two slots: 4 is tried, the number goes back to 2, not tried again before 10
   minutes.
4. **No work waiting** (R3). Nothing is tried, however many answers come.
5. **Too late** (R4). At 10 an answer comes too late: 5, then back one by one to what it had before it tried 10, and no try for
   10 minutes. At 16, kept: 8, then 9 after 20 answers, 16 after 160, the same each hour. Refused again within 20 minutes: it stays at 8. Each try that ends the same way
   doubles that: 20, 40, 80 minutes, then 2 hours each time. After a try that helped it is 10 minutes again. A second
   late answer before any try does not make the wait longer.
   **One question the model never answers in time**: 1 of 100 is always late, the others take a tenth of that time. The
   number still grows. When all are late, it is halved.
6. **A minute of refusals** (R4). At 16 a refusal, then four calls alone that fail, then an answer: 8, not 1. A refusal
   after that: 4.
7. **People** (R5). At 4 with work waiting: three calls of the queue, the fourth place for a person.
8. **Queue at an own server** (R6). More than 20 a minute from the queue; the 21st other call of the same organization
   waits, and one of another organization does not.
9. **Hosted** (R6). The queue is held at the default.
10. **Changed** (R1). A number is entered while a connection had found its own: the entered one counts from the next call,
   and what was found is not used.

## Limits

The time of an answer depends on its length, so 20 answers are a rough measure; a wrong step costs slower answers for
one round, never a lost question. The minute limit counts per API process, as before.
