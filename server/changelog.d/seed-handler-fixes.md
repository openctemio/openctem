### Fixed: duplicates answer 409, the served API spec is valid YAML, usage limits read large storage

- **Duplicates:** a request that would repeat a unique value (a second business unit of the same name, and
  every other mapper that answered 500 for it) now gets 409 "Resource conflict" instead of 500. The answer
  never names the constraint or the value. Sign-in flows and the Jira webhook keep their generic answers, so
  an outsider learns nothing about existing accounts. A CI test keeps new handler error mappers from
  answering 500 for a duplicate.
- **API spec:** `/openapi.yaml` sets only the spec's top-level `host` to the host it was fetched from. It
  used to rewrite every line starting with `host: `, description text included, which made the served spec
  invalid YAML. A Host header that is not a plain host and port is never written into the spec.
- **Organization limits:** `GET /organization/limits` no longer fails with "integer out of range" when the
  stored attachments or content packs add up to more than 2^31 MB.
- **Finding source:** the database no longer accepts `api` as a finding's source. The source is the
  technique that found the issue, not the channel that reported it, and the API never accepted `api`.
  Migration `20261206140436_findings_source_no_channel` replaces the check constraint with the API's list,
  as `NOT VALID`: no table scan, a short lock only, and no stored row is changed. A test keeps the two
  lists equal.
- Docs: none (error status and validation fixes; behaviour matches the documented API)
