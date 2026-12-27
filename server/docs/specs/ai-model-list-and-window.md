# The connection test finds the models and checks the window

- Status: Agreed (24 December 2026)
- Design: [ai-triage.md](../architecture/ai-triage.md)
- Builds on: [ai-provider-choices.md](ai-provider-choices.md), [ai-local-model.md](ai-local-model.md)

## Problem

A person who connects a server has to know the exact name of its model. A server that is still loading its model reads
like a wrong address. And a server whose window is too small passes the test, because the test asks one short question;
some servers then cut a real question without a word.

Solved when the test names the models, says that a model is loading, and says whether a question as long as a typical
finding fits.

## Requirements

- **R1.** The test asks the server which models it has and both forms offer the names for "Model". The field stays free
  text: a server without a list works as before.
- **R2.** At an address of one's own the test works without a model. With one model on the server it is taken and
  tested; with several the person chooses; without a list the person is asked to type the name.
- **R3.** When the server does not have the model, the answer holds the names it has.
- **R4.** The list goes to the address of the connection only, with its sign-in, extra headers, certificate authority
  and address rules, follows no redirect, and counts as part of the one test for the limit of each person.
- **R5.** Only names that could be saved as a model are taken, at most 500, sorted. Nothing else a server writes is
  returned. An address nobody can use reads the same for an organization as before, with or without a model.
- **R6.** Azure lists the models of a region, not the deployments, which are what "Model" needs. No list is offered there.
- **R7.** A server that says it is loading its model gives "The model is still loading. Try again in a moment." A test
  that gets no answer in time says that a model may still be loading.
- **R8.** A test at an address of one's own may take 50 seconds, and neither the request limit of the API nor the page
  ends it before.
- **R9.** At an address of one's own the test sends a second question of about 3,000 tokens, without finding data. When
  the server refuses it as too long, or reports far fewer tokens than were sent, the result says that a typical finding
  does not fit. Without a count or an answer in time it says that this was not checked. The connection counts as
  working in each case.

## Acceptance scenarios

1. **Names** (R1, R5). A list with a name twice, one with a line break and one with `..`: the good ones once, sorted.
2. **Each format** (R1, R4). The list of the OpenAI, Responses, Anthropic and Gemini formats: one GET beside the address
   of the question, same key and headers. Gemini models that cannot answer questions are left out.
3. **One model** (R2). No model typed, the server has one: it is tested and returned.
4. **Several or none** (R2). Nothing is asked, the names are returned, or none.
5. **Model not there** (R3). `model_not_available` with the names.
6. **Redirect** (R4). A list that answers with a redirect: no list, one request.
7. **Blocked address without a model** (R5). The same answer as with one.
8. **Azure** (R6). No request for a list.
9. **Loading** (R7). 503 "Loading model": `model_loading`; a run waits as before.
10. **Slow** (R8). The test routes have a limit above 50 seconds, other routes keep theirs.
11. **Window** (R9). All tokens reported: fits. A third of them, or "too long": too small. No count, or no answer: not checked.
