# Ready-made choices for AI providers

- Status: Agreed (24 December 2026)
- Design: [ai-triage.md](../architecture/ai-triage.md)
- Builds on: [ai-api-standards.md](ai-api-standards.md), [ai-local-model.md](ai-local-model.md)

## Problem

Most providers already work through one of the compatible formats, but a person has to know the format, the address
and where the key goes. Whoever looks for "Mistral" or "Azure" in the list does not find it.

Solved when a person picks the provider by its name, enters a key and a model, and nothing else that the product can
know.

## Requirements

- **R1.** The provider list of both forms (Settings > AI and the console) offers by name: Mistral, Cohere, DeepSeek,
  Groq, OpenRouter, Azure OpenAI, Amazon Bedrock, Claude on Amazon Bedrock, and Vertex AI.
- **R2.** A choice fills in the format, the address and the sign-in. It is not stored: what is saved is the format and
  the address, as if they were typed. A saved connection at such an address shows the name again.
- **R3.** A choice asks only for the part of the address that is different for each account: the Azure resource, the
  AWS region. It takes letters, digits and `-`, so that it can never change the host.
- **R4.** A choice changes the destination. The rules for that hold: the key and the extra headers are entered again,
  the choice to send real data ends. A typed key, typed headers, a certificate authority and the private network
  switch of the connection before are not taken along.
- **R5.** For Amazon Bedrock and Vertex AI the form says that only an API key works for now and that it can expire.
- **R6.** A choice is offered only when the server offers its format.
- **R7.** The hint "the base URL has no /v1" is not given for a provider whose address has none.
- **R8.** An error a gateway puts inside the choice of an answer with status 200 is an error with its own code, not an
  answer.
- **R9.** The address a form shows is the one the server calls, also when the version is in the middle of it.

## Acceptance scenarios

1. **By name** (R1, R2). Groq and a key: the saved provider is `openai_compatible` with Groq's address.
2. **Shown again** (R2). A saved address of Mistral shows "Mistral"; another address shows the format.
3. **Region** (R3). `eu-west-1` gives Bedrock's address in that region. `x.example.com/` and an empty part: no address,
   and nothing can be saved.
4. **Another destination** (R4). From a private server with a key to Groq: the key again, the private switch off, no
   authority.
5. **Expiry** (R5). The sentence for Bedrock and Vertex, not for the others.
6. **Older server** (R6). Without `gemini_compatible` there is no Vertex AI in the list.
7. **No /v1** (R7). DeepSeek with a wrong model path: `wrong_address`.
8. **Error in the choice** (R8). Code 429: `rate_limited`; code 502: away, the run waits; text beside the error is not
   read.
9. **Version in the middle** (R9). `/v1/publishers/google` stays as it is.

## Later

Signing in to Amazon Bedrock with request signing, to Vertex AI with a service account and to Azure with Entra ID.
