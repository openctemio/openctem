# The connection test finds the format of a server

- Status: Agreed (24 December 2026)
- Design: [ai-triage.md, What a test finds out](../architecture/ai-triage.md)
- Builds on: [ai-model-list-and-window.md](ai-model-list-and-window.md)

## Problem

A server at an address of one's own speaks one of four formats: OpenAI chat completions, Anthropic Messages, OpenAI
Responses or Gemini. A person who picks the wrong one reads "Nothing answers in the format chosen" and has to guess.
The product can ask the server.

Solved when the test names the format that answers and the form takes it.

## Requirements

- **R1.** When something answers at an address of one's own, but not in the format chosen, the test asks the same short
  question in the other three, one after the other, and stops at the first that gives a whole answer.
- **R2.** The result stays "not working", with the reason of the format chosen, and names the one found in `format`. The
  form selects it and says so; nothing is saved, and the person tests again.
- **R3.** Only the typed address is asked: same host and base URL, address rules, sign-in choice, extra headers and
  certificate authority. No redirect is followed. No text of the server is returned.
- **R4.** Nothing else starts a search: no connection, a refused key, a missing model, too many requests, an overloaded
  or loading server, or no answer in time.
- **R5.** A stored key and stored extra headers are for the provider they were entered for. A test that uses them does
  not search.
- **R6.** The search is part of the one test for the limits of each person, ends with its time, and gives each format at
  most 10 seconds.
- **R7.** A server can speak more than one format, and be slow with its first answer. When a format ran out of time and
  a later one answers, the earlier one is asked once more; if it answers, it is the one that is named.

## Acceptance scenarios

1. **Found** (R1, R2). OpenAI chosen, the server speaks Anthropic: `wrong_address` with `format` `anthropic_compatible`,
   and the same for each pair of formats.
2. **None** (R1). Nothing fits: the reason of the format chosen, no `format`, four requests.
3. **Same address** (R3). Every request goes to the typed host with the typed headers; a redirect is no answer.
4. **Other failures** (R4). One request each.
5. **Stored key or headers** (R5). No search, for an organization and in the console.
6. **Hosted provider** (R1). No search.
7. **Form** (R2). Both forms select the format and keep the typed key; nothing is saved.
8. **Slow at first** (R7). Gemini chosen, OpenAI runs out of time, Anthropic answers: OpenAI is named when it answers
   now, Anthropic when it still does not.

## Limits

The base URL is not changed: a server that needs `/v1` there is told so by `missing_v1`, not found by the search. With
a wrong model name as well as a wrong format nothing answers, and no format is named.
