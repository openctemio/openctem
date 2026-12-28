# Web Console Environment Variables

The variables the web console (`web/`) reads. [`.env.example`](../../.env.example)
is the template; `src/lib/env.ts` holds the typed accessors and defaults. Operator
configuration of a whole installation is documented at
[docs.openctem.io/configuration](https://docs.openctem.io/configuration/).

## `NEXT_PUBLIC_*` vs server-only

| Property   | `NEXT_PUBLIC_*`                                  | Server-only (no prefix)   |
| ---------- | ------------------------------------------------ | ------------------------- |
| Visible to | Browser and server                               | Server only               |
| Bundled    | Inlined into client JavaScript at **build** time | Read at run time          |
| Use for    | Non-secret display and behaviour settings        | Secrets and internal URLs |

Never put a secret in a `NEXT_PUBLIC_*` variable.

## How the browser reaches the API

The browser never reads an API URL. Client code calls the relative path
`/api/v1/*`; the console's same-origin proxy (`src/app/api/v1/[...path]/route.ts`)
reads the httpOnly session cookie and forwards the call to `BACKEND_API_URL` with
the token as a bearer header. The WebSocket also opens on the console's own
origin (`/api/v1/ws`) and is proxied to the API. So the API port never has to be
reachable from browsers.

## Server-only variables

| Variable              | Default                 | Purpose                                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BACKEND_API_URL`     | `http://localhost:8080` | Where the console's server reaches the API (for example `http://api:8080` in Compose). `localhost` is rewritten to `127.0.0.1`.                                                                                                                                                                                                                                                             |
| `SECURE_COOKIES`      | `true`                  | `Secure` flag on cookies. Set `false` only for local plain-HTTP development.                                                                                                                                                                                                                                                                                                                |
| `TRUST_PROXY_HEADERS` | `false`                 | Pass the client address on to the API (audit log, sessions, IP allowlists, request limits). Set `true` only when every request reaches the console through a proxy that sets `X-Forwarded-For`. The console then sends one address, the right-most `X-Forwarded-For` entry (`X-Real-IP` only when that header is absent); entries to its left are never passed on. Off: no address is sent. |
| `COOKIE_MAX_AGE`      | `604800`                | Refresh-token cookie lifetime in seconds (7 days)                                                                                                                                                                                                                                                                                                                                           |

## Public variables (`NEXT_PUBLIC_*`)

| Variable                                           | Default                 | Purpose                                                                                                                          |
| -------------------------------------------------- | ----------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `NEXT_PUBLIC_APP_URL`                              | `http://localhost:3000` | The console's public URL (CSP `connect-src`, read at run time; Compose and the all-in-one image derive it from the platform URL) |
| `NEXT_PUBLIC_APP_DESCRIPTION`                      |                         | Page description metadata                                                                                                        |
| `NEXT_PUBLIC_TERMS_URL`, `NEXT_PUBLIC_PRIVACY_URL` | (empty)                 | Legal links on the sign-in and register pages; empty shows no notice                                                             |
| `NEXT_PUBLIC_WS_BASE_URL`                          | (empty)                 | WebSocket host override. Leave empty; set only for a same-site host that receives the session cookie                             |
| `NEXT_PUBLIC_COOKIE_DOMAIN`                        | (unset)                 | Cookie `Domain` attribute, when cookies must span subdomains                                                                     |
| `NEXT_PUBLIC_ENABLE_SIDEBAR_BADGES`                | `false`                 | Show live counts in the sidebar (extra API calls on page load)                                                                   |
| `NEXT_PUBLIC_SENTRY_DSN`                           | (empty)                 | Sentry error reporting, see [DOCKER_SENTRY_SETUP.md](DOCKER_SENTRY_SETUP.md)                                                     |

`NEXT_PUBLIC_APP_VERSION` and `NEXT_PUBLIC_APP_COMMIT` are set by the image build.

`NEXT_DEPLOYMENT_ID` (build time, optional) is the Next.js deployment id used for version-skew protection; it defaults to `NEXT_PUBLIC_APP_COMMIT`. A browser tab opened before a deploy then reloads on its next navigation instead of calling server actions that no longer exist, and a client guard (`src/lib/deployment-skew.ts`) covers a refused action call and a script or style file that is gone: the tab reloads once, or, when something was typed, keeps the page and offers Reload. To verify on a test host: open the sign-in page, deploy another version, then sign in from that tab; it reloads once, keeps the email address, says "OpenCTEM was updated. Sign in again.", and the second sign-in works. Builds without a commit (local `next dev`) have no deployment id.

Cookie names are fixed (`auth_token`, `refresh_token`, `app_tenant`,
`app_user_info`, `app_pending_tenants`): the API, the console and the gateway
must agree on them, so they are not configurable.

The legal pages and `security.txt` read `LEGAL_*` and `SECURITY_*` at request
time; see [`.env.example`](../../.env.example).

## Build and development only

| Variable                   | Purpose                                                                 |
| -------------------------- | ----------------------------------------------------------------------- |
| `DOCKER_BUILD`, `CI`       | Skip the environment check (`validateEnv()`) during image builds and CI |
| `NEXT_ALLOWED_DEV_ORIGINS` | Extra origins allowed to reach `next dev`                               |
| `ANALYZE`                  | `true` runs the bundle analyzer (`npm run analyze`)                     |

## Common mistakes

- Reading a server-only variable in a Client Component: it is `undefined` in the
  browser. Call the API through `/api/v1/*` instead.
- Calling the API host directly from the browser: it bypasses the proxy, the
  session cookie and the CSRF header.
- Changing a `NEXT_PUBLIC_*` value on a running container: it was inlined at build
  time, so the image must be rebuilt.
