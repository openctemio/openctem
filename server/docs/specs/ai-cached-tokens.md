# Reading the cached part of a provider's usage

- Status: Building
- Design: [ai-triage.md](../architecture/ai-triage.md), [RFC-133](../rfcs/RFC-133-ai-harness.md) 6a.6

## Problem

Providers keep the start of a prompt and charge less for it when it comes again. They report how much, and we do not read
it. In the Claude format the input tokens leave the kept part out, so our count is too low there and the monthly limit
does not hold.

Solved when the input tokens of every answer are the whole input, and how much of it was read from or written to the
cache is known wherever the provider says so.

## Requirements

- **R1.** The input tokens are always the whole input, cached parts included, in every format. Limits and totals use them.
- **R2.** With each answer come two parts of the input: read from the cache, and written to it. They are never added to
  the total.
- **R3.** What the provider does not report is unknown, not 0. A reported 0 is 0. An estimated usage has unknown parts.
- **R4.** The names are those of the format:

  | Format | Whole input | Read | Written |
  |---|---|---|---|
  | OpenAI chat completions | `prompt_tokens` | `prompt_tokens_details.cached_tokens`, or `prompt_cache_hit_tokens` | `prompt_tokens_details.cache_write_tokens` |
  | OpenAI Responses | `input_tokens` | `input_tokens_details.cached_tokens` | `input_tokens_details.cache_write_tokens` |
  | Claude | `input_tokens` + read + written | `cache_read_input_tokens` | `cache_creation_input_tokens` |
  | Gemini | `promptTokenCount` | `cachedContentTokenCount` | not reported |

- **R5.** A part that cannot be right (not a whole number, below 0, larger than the whole input) is unknown. It never makes
  an answer fail.
- **R6.** When one question took several calls, a part is the sum only if every call reported it.

## Acceptance scenarios

1. **Every format, reported** (R1, R2, R4). Whole input, read and written as in the table.
2. **Not reported, and 0** (R3). Unknown, and 0.
3. **Claude, almost everything cached** (R1). `input_tokens` 5, read 1,800, written 200: the input is 2,005.
4. **Nonsense** (R5). The answer is used, the part is unknown.
5. **Two calls** (R6). Both report: the sum. One does not: unknown.

## Permissions and isolation

- Nothing new can be read. The parts are in no answer of the API and on no page: on a connection that several
  organizations share they could tell one of them what another one asked.

## Data

- Migration: none. The parts are not stored; that comes with the first request that asks a provider to keep something.

## Out of scope

- Asking a provider to keep something, the order of the prompts, storing or showing the parts.
- Cost: the server has no price list. When it gets one, a part costs its own price where the list has one, else the
  normal price.

## Tests

| Requirement | Test |
|---|---|
| R1 to R5 | `internal/infra/llm` `TestCachedTokens` |
| R6 | `internal/infra/llm` `TestCachedTokens_SeveralCalls` |
