# A model in the own network

- Status: Draft
- Design: [ai-triage.md](../architecture/ai-triage.md), [air-gapped.md](../deployment/air-gapped.md)
- Builds on: [ai-api-standards.md](ai-api-standards.md), [ai-internal-platform-model.md](ai-internal-platform-model.md)

## Problem

A model server in the own network (vLLM, Ollama, the llama.cpp server) speaks the OpenAI format, but answers in ways
a hosted provider does not: it thinks aloud before the answer, wraps the JSON in a code fence, has a small window for
question and answer, and loads the model at the first question. A useful answer is then refused, or a long question
reads as a broken connection.

Solved when such a server works with the platform's settings alone, and what it cannot do is said in one plain sentence.

## Requirements

- **R1.** A connection at an address of one's own needs no key.
- **R2.** The model's thinking is never part of the answer: not in a field of its own, and not as text between
  `<think>` and `</think>` (or `<thinking>`) before the answer. The opening mark may be missing. An answer in
  parts is read from its text parts. When it cannot be told
  where the thinking ends (no end, or more than one), there is no answer: finding text may hold the mark.
- **R3.** Thinking counts toward the limit of an answer. After an answer with thinking, the next questions to this
  address and model get 6,000 tokens more. An answer that was cut because of it is asked once more, when the time left allows
  it. Both calls count toward the monthly limit. A connection test is never asked twice.
- **R4.** When the longer limit does not fit the model's window, the question is sent with the usual one.
- **R5.** JSON inside a code fence is read when the fence is the whole answer. Text around it, or a second fence, is
  not removed: the answer stays invalid.
- **R6.** Missing usage is estimated from everything the model wrote, its thinking included.
- **R7.** "Too long for the window" is recognized in the words of vLLM, llama.cpp and SGLang. Only that finding gets
  `input_too_large`; the connection goes on.
- **R8.** A server that is loading its model (status 503) is one that is away: the run waits and loses nothing. A
  server that holds the question while it loads needs "Time for an answer" to be longer than the loading.
- **R9.** A model name may hold `/` and `:`, and may start with `/`, as a server names a model by its folder.
- **R10.** Whoever plans many questions can read how fast the connection may be asked, whether an administrator chose
  these numbers, and who can change them: the platform's administrator, or the organization's for its own connection.

## Acceptance scenarios

1. **No key** (R1). No `Authorization` header, an answer.
2. **Thinking** (R2). In each of the two fields, in the text with and without the opening mark, and as a part of its
   own: only the answer.
3. **Thinking not told apart** (R2). No end, or two ends with a forged answer after the first: `invalid_response`.
4. **Cut by thinking** (R3). Two calls, the second with more room; the tokens of both are counted. The next question
   starts with the room.
5. **Little time left** (R3). No second call: `answer_cut`.
6. **Window too small for the room** (R4). Sent once more with the usual limit.
7. **Code fence** (R5). With and without `json`: read. A sentence before it: unchanged.
8. **No usage, much thinking** (R6). The estimate is larger than for the answer alone.
9. **Window** (R7). Each server's sentence gives `input_too_large`, and the next question is sent at once.
10. **Loading** (R8). 503 "Loading model": the run waits. An answer after the time allowed for it: accepted.
11. **Error in a 200** (R7). In the shapes of these servers: an error with the right code.
12. **Names** (R9). `org/model`, `model:7b`, `host/org/model:Q4_K_M` and `/models/m` arrive unchanged; `a/../b` is refused.
13. **Speed** (R10). Nothing chosen, one number chosen and both, for the platform's connection and an own one.

## Known limit

Ollama cuts a question that is longer than its window and does not say so. The window has to be set on that server
([air-gapped.md](../deployment/air-gapped.md)).
