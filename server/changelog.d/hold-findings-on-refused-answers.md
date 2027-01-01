### Behaviour change: findings matched only on refused requests are held for a check

- A scanner finding above informational whose every stored answer refused the request (401, 403, 429 or 503) is marked "Held for a check", with the reason. Checks about the refusal itself (response headers, a login or admin panel) are not held unless they name a CVE.
- A daily job applies the same rule once to stored findings that are new and never confirmed, and writes it on their timeline.
- A held finding is no longer closed by any automatic rule. It stays listed with its priority and deadline.
- The finding page shows that a finding is held and why.

Docs: server/docs/architecture/held-findings.md
