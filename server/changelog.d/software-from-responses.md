### Added: software versions are confirmed from finding responses

- A scan finding's own HTTP responses (`Server`, `X-Powered-By`, the `generator` tag) now confirm software the asset already has, also on paths the HTTP probe does not read. A version marked gone comes back and its findings are matched again.
- Responses never add a new product or version, and answers from another host, block pages, 5xx and 429 answers, and values the request itself sent are ignored.
- Docs: server/docs/architecture/asset-technologies.md, server/docs/architecture/vulnerability-matching.md
