# OpenCTEM

[![API CI](https://github.com/openctemio/openctem/actions/workflows/api-ci.yml/badge.svg?branch=develop)](https://github.com/openctemio/openctem/actions/workflows/api-ci.yml)
[![Web CI](https://github.com/openctemio/openctem/actions/workflows/web-ci.yml/badge.svg?branch=develop)](https://github.com/openctemio/openctem/actions/workflows/web-ci.yml)
[![CodeQL](https://github.com/openctemio/openctem/actions/workflows/codeql.yml/badge.svg?branch=develop)](https://github.com/openctemio/openctem/actions/workflows/codeql.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

**OpenCTEM is an open-source platform that shows you what attackers can reach in your
estate, which weaknesses matter most, and whether the fixes really worked.** It
finds your internet-facing assets, gathers findings from your scanners in one place,
ranks them by real risk, and follows each one until it is fixed and re-tested.

![The OpenCTEM dashboard: what would cut exposure most, and the flow of findings from scanners to outcomes](docs/assets/readme/dashboard-dark.png)

*Demo data only: the screenshots use a made-up organization and example domains.*

## What you get

- **One list of findings** from many scanners and imports, de-duplicated, with
  known-exploited and ransomware flags and due dates.
- **A map of your attack surface**: what you expose on the internet, what is new,
  and a grade that tells you what to fix to raise it.
- **Exposure chains**: possible paths from an internet-facing entry point to an
  asset with a critical or known-exploited finding, ranked by urgency.
- **A fix plan**: open tasks ranked by the risk each one removes, with due dates.
- **Re-tests that close the loop**: a finding closes when a re-test confirms the fix.
- **Self-hosted**: runs on your own Linux host with Docker Compose, or on Kubernetes.

| | |
|---|---|
| ![Findings list ranked by priority, with due dates](docs/assets/readme/findings.png) | ![Attack surface overview with a posture grade](docs/assets/readme/attack-surface.png) |
| **Findings**: ranked by priority, with signals and due dates | **Attack surface**: what you expose, and what to fix first |
| ![Exposure chains ranked by urgency](docs/assets/readme/exposure-chains.png) | ![Fix plan with tasks ranked by risk removed](docs/assets/readme/remediation.png) |
| **Exposure chains**: possible paths to your riskiest assets | **Remediation**: a fix plan ranked by risk removed |

## Get started

On a Linux host with Docker and 4 GB of memory or more:

```bash
cd server/deploy
./install.sh
```

The script asks a few questions (every default is one Enter), starts the stack and
prints how to sign in. Details are in [Deploying](#deploying) below. Documentation:
[docs.openctem.io](https://docs.openctem.io). Website: [openctem.io](https://openctem.io).

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/architecture-dark.svg">
  <img alt="How OpenCTEM fits together: people, your own AI agents and tools reach a gateway on your server; the gateway routes to the web apps and the API server, which uses PostgreSQL, Redis and a signer without network access; the built-in AI agents use a language model you choose; sensors near your assets connect out, run signed jobs and scan your assets" src="docs/assets/readme/architecture-light.svg">
</picture>

The platform runs on one server. Sensors run near the assets you want to test and connect out
to the platform, so the platform needs no route into your networks. Each job a sensor runs is
signed by the signer, a separate process with no network access.

AI is optional and off until you turn it on. It comes in three parts:

- **Built-in AI agents** explain and sort findings, and can ask for a retest or a decision.
  They never approve, close or change settings: a person does.
- **A language model you choose** does the thinking: a provider with your own key, or a model you
  run yourself. Secrets are masked before anything is sent.
- **Your own AI agents**, such as Claude or opencode, can connect to the platform's MCP server.
  They see only what the person who connects them may see.

More detail: [architecture overview](server/docs/architecture/overview.md) and
[AI analysis](server/docs/architecture/ai-analysis.md).

## What is in this repository

This repository holds the parts that ship together:

| Directory | What | Image |
|---|---|---|
| [`server/`](server/) | Go API server, migrations, admin CLI (module `github.com/openctemio/openctem/server`) | `ghcr.io/openctemio/openctem-server` (`openctem-api` up to v0.22.x) |
| [`web/`](web/) | Next.js web console, and the platform console for platform administrators (same source, `console` build target) | `ghcr.io/openctemio/openctem-web`, `ghcr.io/openctemio/openctem-console` |
| [`deploy/allinone/`](deploy/allinone/) | API + web + platform console + gateway in one container (Postgres/Redis external) | `ghcr.io/openctemio/openctem` |

Released separately, in their own repositories:
[sensor](https://github.com/openctemio/sensor) (runs scans in your networks),
[sdk-go](https://github.com/openctemio/sdk-go),
[ctis](https://github.com/openctemio/ctis) (shared contract),
[ci](https://github.com/openctemio/ci) (CI/CD runner and pipeline integrations),
[sast-rules](https://github.com/openctemio/sast-rules) (the signed SAST rules pack for opengrep),
[helm-charts](https://github.com/openctemio/helm-charts),
[openctem-ansible](https://github.com/openctemio/openctem-ansible) (hardened VM install kit),
[docs](https://github.com/openctemio/docs) (public documentation, published at
[docs.openctem.io](https://docs.openctem.io)).

## Repository layout & history

The monorepo was formed on 2026-10-02
([RFC-020](server/docs/rfcs/RFC-020-api-ui-monorepo.md)):

- **`openctemio/api` → `server/`.** Its Go code moved here; the module path is now
  `github.com/openctemio/openctem/server`.
- **`openctemio/ui` → `web/`**, with its history.
- **This repository was created on 2026-12-22** with the full commit history. Issues, pull requests
  and releases before that date stay in the former repository, which is not public. Numbers in the
  changelog and in commit messages from before v0.35.1 refer to it, not to this one.
- **Images** moved from `ghcr.io/openctemio/api` / `ui` to `openctem-api` / `openctem-web` at v0.9.0. The server image is `openctem-server` from v0.23.0;
  `openctem-api` and `api` keep their v0.22.x and earlier tags and receive no new ones.
- `openctemio/agent` had already become [openctemio/sensor](https://github.com/openctemio/sensor) (RFC-023).

More: [repository map](server/docs/development/repositories.md),
[CI/CD and releases](server/docs/development/ci-cd.md).

## Quick start (development)

```bash
make setup     # go mod download, npm ci, enable git hooks
make dev-api   # see server/README.md for Postgres/Redis
make dev-web   # http://localhost:3000
make check     # what CI runs, both components
```

## Deploying

### Quick start (self-hosting with Docker Compose)

On a Linux host with 4 GB of memory or more, from a checkout of a release tag
(or the release's verified `openctem-compose-vX.Y.Z.tar.gz` bundle, see
[the guide](server/docs/deployment/docker.md#one-command-install)):

```bash
cd server/deploy
./install.sh
```

It checks Docker and the host, asks for the host name, the TLS mode, the first
administrators and the bundled sensor (Enter accepts each default), writes
`.env` with generated secrets, verifies the image signatures, starts the stack,
waits until it is healthy and prints the URLs and how to sign in.
`./install.sh --help` lists the options for unattended installs.

- **Compose, one HTTPS port:** [`server/deploy/docker-compose.yml`](server/deploy/docker-compose.yml)
  runs the gateway ([`server/deploy/gateway`](server/deploy/gateway), Caddy), web, the
  platform console, API, the job signer, Postgres and Redis, plus one-shot
  migration and bootstrap containers; only the gateway is published.
- **All-in-one image:** `ghcr.io/openctemio/openctem` embeds the same gateway.
  ```bash
  docker run -d -p 443:443 -v openctem-data:/data \
    -e OPENCTEM_HOSTNAME=ctem.example.com \
    -e DB_HOST=db.example.com -e DB_PASSWORD=... -e DB_SSLMODE=require \
    -e REDIS_HOST=redis.example.com -e REDIS_PASSWORD=... -e REDIS_TLS_ENABLED=true \
    -e APP_ENCRYPTION_KEY=... \
    -e FINGERPRINT_KEY=... \
    ghcr.io/openctemio/openctem:vX.Y.Z
  ```
  An unset `APP_ENV` means `production`, so the container refuses to start
  until the production checks pass: `DB_SSLMODE` `require` or `verify-full`, a
  Redis password of 32+ characters with `REDIS_TLS_ENABLED=true` (plus
  `REDIS_TLS_CA_FILE` for a private CA), an `APP_ENCRYPTION_KEY` (`openssl rand
  -hex 32`; keep it, the stored credentials need it), a `FINGERPRINT_KEY`
  (`openssl rand -hex 32`; keep it, never rotate it), and no secret left at
  example text. The session secret `AUTH_JWT_SECRET` is derived from
  `APP_ENCRYPTION_KEY` when unset; set it (64+ characters, `openssl rand -hex
  64`) to rotate the two independently.
  For a throwaway trial without TLS to the datastores, set `APP_ENV=development`
  explicitly; never for real data.
  `--entrypoint /opt/openctem/api/server ... -check-config` validates the
  settings without starting anything.
  `GATEWAY=on` (default) serves only :443 (`OPENCTEM_TLS_MODE` internal | acme |
  files | http, as in the Compose gateway); `GATEWAY=off` serves the API on :8080
  and the web on :3000 for your own proxy. `/data` keeps attachments and the
  gateway's CA: mount a volume.
- **Kubernetes:** [helm-charts](https://github.com/openctemio/helm-charts).

Installation, configuration and operations are documented at
[docs.openctem.io/install](https://docs.openctem.io/install/).

## Releases

One tag, `vX.Y.Z`, releases every image from the same commit: `openctem-server`,
`openctem-web`, `openctem-console`, `openctem` (all-in-one), `openctem-gateway`, `migrations`, `seed`, all
multi-arch (amd64, arm64), signed with cosign, with a signed SPDX SBOM
attestation (also attached to the release) and a signed SLSA build provenance
per image. The release notes carry
the `cosign verify` and `cosign verify-attestation --type spdxjson` commands for
the tag. The pre-monorepo names `ghcr.io/openctemio/api` and `ghcr.io/openctemio/ui` receive
best-effort copies during a transition window (v0.9.0 has no `ui` copy); use the
current names. See
[`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml).

## The API contract

`server/api/openapi/swagger.yaml` is generated from the Go handler annotations
(gated by `server/scripts/check-openapi.sh`), and the web wire types in
`web/src/lib/api/generated/api.types.ts` are generated from that file. Neither
is committed: run `make generate` after cloning or pulling (`make
generate-docker` needs only Docker). CI type-checks the web against the
contract a pull request produces, so a change to the API contract and the web
code that consumes it land in one pull request, and it posts the contract
changes (breaking changes, route gate changes) on the pull request.

## Documentation

- User and operator documentation: [docs.openctem.io](https://docs.openctem.io)
- Engineering documentation (architecture, development, RFCs): [`server/docs/`](server/docs/README.md)
  and [`web/docs/`](web/docs/README.md)

## Contributing / security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described
in [SECURITY.md](SECURITY.md), never in a public issue.
