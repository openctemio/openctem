# Error responses and status text a person reads

Every error body, and every stored status a read returns (an integration's
`status_message`, a step's or task's `error_message`), is read by a person:
in a toast, on a row, in a CI log. This page says what that text may hold and
how the code keeps it that way. The envelope itself is in
[api-conventions.md §10](api-conventions.md#10-errors-in-full-d2-d5).

## What a person sees

- The web picks the words from the `code` (`errors.<CODE>` in
  `web/src/lib/i18n/dictionaries/{en,vi}`), with the values in
  `details.params`, and adds the action that fixes it ("Add API token").
- The `message` is a safe English fallback for API clients, CI output and a
  code the web does not know yet.
- An unexpected failure (5xx) says what could not be done and shows
  "Reference" with the request id, which support finds in the server log.

## What never reaches a message

Entity ids (a UUID means nothing to a person; the page already names the
thing), SQL and driver errors (constraint and table names), dial, DNS and TLS
errors (internal hosts and ports), file paths, Go runtime and decoding text,
loopback or cluster host names and an upstream service's raw body. The
original error goes to the log with the request id.

The addresses and names of a tenant's own assets are not internal: "10.0.0.0/8
is outside the scope" stays as it is.

## How the code enforces it

1. **Cleaning at write time** (`pkg/apierror/safe.go`). Every response from
   `pkg/apierror` passes its message through `SafeMessage`: a message with
   technical text is replaced by the code's default message (the original is
   logged at WARN with `request_id`), UUIDs are cut out, the generic prefixes
   of the shared domain errors ("validation error: ") are dropped, and the
   length is capped. This is the last net, not the design.
2. **Codes first** (`pkg/apierror/codes.go`). New errors are
   `apierror.FromCode(apierror.CodeX)` with `WithParams(apierror.Params{...})`:
   the status and the default message come from the registry, and parameter
   values that look like ids or technical text are dropped. An unregistered
   code given to `FromCode` answers 500, so the gap is seen in review.
3. **The gate** (`tools/lint/errleak`, run in API CI). It fails on a function
   that gains one of: `err.Error()` or a formatted error in an `apierror`
   message (`echo`); an id formatted into an `apierror` message
   (`id-message`), into a sentinel-wrapped error a handler echoes (`wrap-id`)
   or into a domain error message (`domain-id`); a lower error's text inside a
   sentinel-wrapped error (`wrap-err`); a stored status built from an error's
   text (`status`); `err.Error()` in a raw JSON body (`raw-json`); an id in an
   audit event message (`audit-id`). Today's findings are a shrink-only
   baseline (`baseline.txt`): a PR that fixes a site lowers its line.
4. **One mapper for service errors** (`pkg/apierror/service_error.go`). A
   handler turns an error returned by a service into a response with
   `apierror.WriteServiceError(w, h.logger, err, "<Resource>")` (or
   `FromServiceError` when it adds to the error first). It maps every shared
   sentinel: not found 404, already exists and conflict 409, validation and
   invalid input 400, unauthorized 401, forbidden 403, query timeout 503,
   anything else a generic 500 with the error in the log only. A 4xx carries
   the sentence the service wrapped around the sentinel (or a domain error's
   message and details); a 404 names the resource, never the service text. A
   per-handler mapper keeps only its own coded cases and falls through to it.
   `tests/unit/error_mapping_guard_test.go` fails on a new hand-mapped shared
   sentinel (`errors.Is(err, shared.ErrNotFound)` and the rest), a new
   `err.Error()` outside a log call, or a plain-text `http.Error` in the HTTP
   layer; today's sites are a shrink-only baseline
   (`tests/unit/testdata/error_mapping_baseline.txt`). A deliberate line (a
   not-found that means "nothing yet") carries `//errmap:ok <reason>`.
5. **Tests.** `pkg/apierror/safe_test.go` writes the leak samples found in the
   code (SQL, dial, DNS, paths, decode errors, upstream bodies, ids) through
   every constructor and checks the wire body.

## Stored status text

A failure recorded on a row is shown later in a 200 response, so it follows
the same rule: store a code and a safe sentence, log the cause. Reads pass
older rows through `SafeMessage`.

## Outbound calls to an address an organization chose

A call the platform makes for an organization (a connection test, a rule
source fetch, a program scope sync, a ticket move, a notification) fails in
fixed words only: `httpsec.ClassifyOutbound` maps the error to a class
(could not connect, timed out, certificate not trusted, credentials refused,
not found, rate limited, server error, unusable answer, failed) and its
sentence. A URL refused before any call is worded by
`httpsec.DestinationRefusal`. A name that does not resolve and a name that
resolves to an address the outbound policy does not allow are one answer on
purpose, and a failed lookup is never a "timeout": any difference would tell
which names exist inside the platform's network. The cause goes to the log,
sanitized (`logger.SanitizeError`). Stored delivery failures are worded on
read (`integration.PublicDeliveryError`), so older rows are covered.

## Writing a message

"Could not <action> <object>." + why, if known + what to do. No ids, no
"Please", no blame. Name the object ("Jira SEC"), never its id.
