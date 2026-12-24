### Changed: the test of an AI connection says what is wrong

- The test tells apart: key refused, no permission, wrong address, a base URL without `/v1`, model not found, certificate not trusted, no answer in time, too many requests, and an answer in another format. Each comes with what to do, in English and Vietnamese.
- The console also names problems of the network (name not found, connection refused, no connection in time, the outbound proxy) and shows the reason under the Test button. Its API answers the name of the problem in `details.problem`.
- Settings > AI has one sentence for an address that cannot be used, on save (`AI_ADDRESS_REFUSED`) and on test. Saves of an address are limited like tests, for each person.
- In the console, a private or http address with "Allow private addresses" off is refused with a sentence that names the switch.
- Docs: server/docs/architecture/ai-triage.md (Providers), server/docs/specs/ai-api-standards.md
