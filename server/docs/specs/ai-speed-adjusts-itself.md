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
- **R4.** A sign of overload (R8) halves the number at once. After each 20 answers it is one more, up to the number it had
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
- **R8.** Signs of overload, for a number that was found and for a chosen one:
  - *a refusal for too many requests (429)*: one is enough, as before;
  - *late answers*: at least two different questions were late within one window, and fewer than two others were answered for each late one.
    The window is twice the time limit of the late call and ends with it. The same question late again is still one question.
    An answer that arrives after the time limit and is thrown away is a late one, never an answered one.
  Nothing else halves the number. An error of the server (5xx) holds the connection, as before.
- **R9.** One late question alone changes nothing: not the number, not the wait before the next try, not the answers counted on the way back.
  It gets its three tries, after 1 and 10 minutes, and then goes to a person with the reason (R49 of `ai-check-findings.md`, unchanged).
- **R10.** A round of 20 answers in which a question was late, without a sign of overload, is not judged. It begins anew, three times at most;
  the fourth is judged. So a silent question does not end a try, and many of them cannot keep a try open for ever.
- **R11.** A server that hangs for all is slowed down and stopped as before. The questions under way are late together: that is one cut, not one
  each. Questions that began after the cut and are late too cut again, down to 1. With one question at a time the second different one that is late
  is the sign. When nothing is answered the check asks its small question; without an answer to that it stands still, and people are told once (R49, R50, R55).
- **R12.** What is remembered is the time and the identifier of the finding, for one connection and one window. No text, no person. A call without a
  finding counts as a question of its own. All API processes share it, and the decision is one step in the store. When the store cannot be read, a late
  answer halves the number. A connection of the platform serves several organizations: no message, log line, reply or count shows one of them
  that a question of another one was late. What an organization sees is the number of its connection, as before.

## Acceptance scenarios

1. **Chosen** (R1). 3 places chosen, always work waiting, fast answers: never more than 3. A chosen minute limit, from
   the form or the environment, holds the queue back at a server of one's own.
2. **Grows** (R2, R3). A server that does more at once gets 4, 6, 10, then 16, and never more.
3. **Does not help** (R3). A server with two slots: 4 is tried, the number goes back to 2, not tried again before 10
   minutes.
4. **No work waiting** (R3). Nothing is tried, however many answers come.
5. **Overload** (R4). At 10 there is a sign of overload: 5, then back one by one to what it had before it tried 10, and no try for
   10 minutes. At 16, kept: 8, then 9 after 20 answers, 16 after 160, the same each hour. Refused again within 20 minutes: it stays at 8. Each try that ends the same way
   doubles that: 20, 40, 80 minutes, then 2 hours each time. After a try that helped it is 10 minutes again. A second
   sign before any try does not make the wait longer.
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
11. **One silent question, few others** (R8, R9): 6 places, 2 under way, one of them never answers, the other ones take a sixth of the limit: still 6 after its three tries.
12. **Alone** (R9): 2 places, only the silent question runs, late three times: still 2.
13. **During a try** (R10): from 2 to 4, one of the three places is held by it: 4 is kept, because it brings more. With a server that has two slots the try still ends at 2.
14. **Many silent ones** (R10): one in every round: the fourth round is judged.
15. **All hang** (R11): 6 under way, all late together: 3, not 1. The next ones late: 1. The check stands still, one notice, no finding counted as failed.
16. **Hangs with one at a time** (R11): 2 places, one background question at a time: the second different one that is late halves the number.
17. **Slow for all** (R8): of 5 under way two are late and three are answered just in time: halved.
18. **Two silent ones on a healthy server** (R8): both late, 12 others answered in the window: nothing changes. With 3 answered: halved.
19. **Refusal** (R8): one 429 with 20 answers beside it: halved.
20. **Chosen number** (R8): 5 entered: scenarios 11, 15 and 19 with the same result, never above 5.
21. **Two processes** (R12): the two late questions end in different processes at the same moment: one cut. Another connection: untouched.
22. **Store away** (R12): a late answer halves; the call itself returns its own error.
23. **Up to the person** (R9): the silent question has gone to a person with "no answer in time" after three tries, all others are answered.
24. **Two organizations on one connection** (R12): the late questions are of A. B sees no message, no finding identifier, no count and no log line of its own
    about it, in the page of its check, its settings and its notices. The two late ones of A and B together still count as two different questions.
25. **Answered too late** (R8): the answer comes one second after the limit and is thrown away: it counts as late. Two such questions with nothing else
    answered halve the number; it is not one of the 20 answers of a round.
26. **An older server beside a new one** (R4). During an upgrade a server of the version before cuts without noting the number to
    come back to, and an earlier one stands there. The connection then grows at most to that earlier number, never above 16, and
    the next cut sets it right.

## Limits

The time of an answer depends on its length, so 20 answers are a rough measure; a wrong step costs slower answers for
one round, never a lost question. The minute limit counts per API process, as before.

A model that is slow for only one question at a time, and answers nothing else, is seen at the second different question, so up to two time limits
later than today. Two silent questions with almost nothing beside them still halve the number once; the way back is R4.
