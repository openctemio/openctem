### Fixed: large signed sensor uploads no longer fail with 401

- A signed sensor request (a key-bound sensor) between 10 MiB and its route's limit, such as a 12 MiB results
  upload or feed relay file, was refused with `401`. The authenticator read the whole body under the global
  10 MiB limit to check its `Content-Digest`. Now the signature is verified over the headers,
  `Content-Digest` included, and the body is hashed as the route reads it, under the route's own limit. A body
  that does not match its digest is refused when its end is read, before the route acts on it. A body over the
  route's limit answers `413`. Nothing is buffered before the route's throttles run.
- The validation evidence, lookup result and feed relay "done" routes now read their JSON body whole before
  decoding it.
- Docs: server/docs/rfcs/RFC-052-sensor-pairing-and-authorization.md (§4.3)
