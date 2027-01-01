### Security: a refused retest no longer closes a finding by itself

- A retest whose request is answered with a refusal (a 4xx status, or two
  access-denied answers for an exposed page) can be a block and not a fix. It is
  still reported as a confirmed fix, but with auto resolve on and closing mode
  `auto` it now waits in Ready to close for a person instead of resolving.
- A successful answer closes as before, and so does an exposed page that now
  answers 404 or 410.
- Docs: server/docs/architecture/continuous-retest.md
