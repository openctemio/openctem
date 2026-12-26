<p>
  <a href="https://openctem.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/hero-dark.svg">
      <img alt="OpenCTEM. See what an attacker would use first. Scope, discover, prioritize, validate, mobilize." src="docs/assets/readme/hero-light.svg" width="100%">
    </picture>
  </a>
</p>

[![API CI](https://github.com/openctemio/openctem/actions/workflows/api-ci.yml/badge.svg?branch=develop)](https://github.com/openctemio/openctem/actions/workflows/api-ci.yml)
[![Web CI](https://github.com/openctemio/openctem/actions/workflows/web-ci.yml/badge.svg?branch=develop)](https://github.com/openctemio/openctem/actions/workflows/web-ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

OpenCTEM shows you what attackers can reach in your estate, which weaknesses matter most, and
whether the fixes really worked. It gathers the findings of your scanners in one place, ranks them
by real risk, and follows each one until a re-test confirms that it is gone. It is open source, and
you run it on your own server.

**[Install](#get-started)** &nbsp;&nbsp; [Documentation](https://docs.openctem.io) &nbsp;&nbsp; [Website](https://openctem.io) &nbsp;&nbsp; [Connect your AI agent](https://docs.openctem.io/user-guide/12-connect-an-ai-assistant/)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/dashboard-dark.png">
  <img alt="The OpenCTEM dashboard: findings flow from the scanners on the left through a ring of open findings by priority to the outcomes on the right" src="docs/assets/readme/dashboard-light.png" width="100%">
</picture>

## What it does

| | |
|---|---|
| ![Attack surface overview with a posture grade](docs/assets/readme/attack-surface.png) | ![Findings list ranked by priority, with due dates](docs/assets/readme/findings.png) |
| **Know what you expose.** Internet-facing assets, what is new, and a grade that says what to fix to raise it. | **One list of findings.** From many scanners and imports, without duplicates, with known-exploited flags and due dates. |
| ![Exposure chains ranked by urgency](docs/assets/readme/exposure-chains.png) | ![Fix plan with tasks ranked by risk removed](docs/assets/readme/remediation.png) |
| **See the way in.** Possible paths from an entry point on the internet to an asset with a dangerous finding. | **Fix what counts.** Tasks ranked by the risk each one removes. A finding closes when a re-test confirms the fix. |

*The screenshots use a made-up organization and example domains.*

## Works with what you already have

| | |
|---|---|
| **Your scanners** | Drop in a file and the format is recognized: 26 formats, among them Nessus, Qualys, Nmap, ZAP, SARIF, Trivy, Grype, CycloneDX, SPDX and CSAF. Any other CSV, JSON or XML export works with a mapping you build once. A connector keeps Tenable.sc in sync (beta). |
| **Your networks** | Sensors run beside your assets with nuclei, subfinder, dnsx, naabu, httpx and katana. They connect out, so you open no port. You start one with a single command. |
| **Your pipelines** | GitHub Actions, GitLab CI, Azure Pipelines, Bitbucket, CircleCI and Jenkins report without a stored secret. A gate can stop a merge when it adds a risk you do not accept. |
| **Your tickets and chat** | Jira Cloud and GitHub Issues, with status in both directions. Email, Slack, Teams, Telegram, Discord, Mattermost, Splunk and signed webhooks. |
| **Your sign-in** | Google Workspace, Microsoft Entra ID, Okta or any SAML provider, SCIM for people and groups, and two-factor sign-in. |
| **Your AI** | Claude, OpenAI, Gemini or a model on your own server for the built-in agents. Claude Code, Codex, Cursor, opencode and other MCP clients can ask the platform questions. |
| **Your servers** | Docker Compose, one container, Kubernetes, Ansible or plain binaries, on amd64 and arm64, also without internet access. |

## What you can rely on

- **It covers the whole loop.** Scope, discovery, priorities, validation and fixing share one list and one
  history. Scanner results, pentests and bug bounty reports live side by side.
- **Priorities explain themselves.** Known exploitation, likelihood, reachability and the value of the asset
  go into one class from P0 to P3, and you can open it to see why.
- **Closed means checked.** A scan closes a finding only after the same check has looked again and the
  problem is gone.
- **One fix, many findings.** Findings that one upgrade solves are grouped, and the plan starts with what
  removes the most risk.
- **New vulnerabilities find you.** They are matched against the software you already run, without a new scan.
- **Nothing runs without a signature.** Every scan job is signed, limited to your scope, and written to an
  audit log that shows tampering.
- **Made for more than one team.** Many organizations on one installation, roles you can shape, and each
  person sees only their part. The console speaks English and Vietnamese.

## Get started

You need a Linux host with Docker and 4 GB of memory or more.

```bash
git clone https://github.com/openctemio/openctem.git
cd openctem/server/deploy
./install.sh
```

The installer asks a few questions, and Enter accepts each default. It verifies the image signatures,
starts everything and prints the address and how to sign in.

Other ways to run it: [Kubernetes](https://docs.openctem.io/install/kubernetes/),
[a hardened server with Ansible](https://github.com/openctemio/openctem-ansible),
[without internet access](https://docs.openctem.io/install/air-gapped/), or
[one container](#all-in-one-image).

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/architecture-dark.svg">
  <img alt="How OpenCTEM fits together: people, your own AI agents and tools reach a gateway on your server; the gateway routes to the web apps and the API server, which uses PostgreSQL, Redis and a signer without network access; the built-in AI agents use a language model you choose; the platform's own outgoing connections can go through your proxy; sensors near your assets connect out, run signed jobs and scan your assets" src="docs/assets/readme/architecture-light.svg">
</picture>

The platform runs on one server. Sensors run near the assets you want to test and connect out to
it, so the platform needs no route into your networks. Each job is signed by a separate process that
has no network access, and a sensor checks the signature before it runs anything.

If your network lets nothing out without a proxy, set one in the console: the platform's own outgoing
connections, such as tickets, chat and the language model, then go through it. Each kind of connection
can have its own route.

AI is optional and off until you turn it on:

- **Built-in AI agents** explain and sort findings, and can ask for a retest or a decision.
  They never approve, close or change settings: a person does.
- **A language model you choose** does the thinking: a provider with your own key, or a model you
  run yourself. Secrets are masked before anything is sent.
- **Your own AI agents**, such as Claude or opencode, can connect to the platform's MCP server.
  They see only what the person who connects them may see. The [skills](skills/README.md) show them how
  to work with it.

Read more in the [architecture overview](server/docs/architecture/overview.md) and
[AI analysis](server/docs/architecture/ai-analysis.md).

## Take part

Questions, bugs and ideas are welcome in the [issues](https://github.com/openctemio/openctem/issues).
To send a change, start with [CONTRIBUTING.md](CONTRIBUTING.md).

Found a security problem? Report it privately as described in [SECURITY.md](SECURITY.md), never in a
public issue.

## For developers

```bash
make setup     # go mod download, npm ci, enable git hooks
make dev-api   # see server/README.md for Postgres/Redis
make dev-web   # http://localhost:3000
make check     # what CI runs, both components
```

| Directory | What | Image |
|---|---|---|
| [`server/`](server/) | Go API server, migrations, admin CLI (module `github.com/openctemio/openctem/server`) | `ghcr.io/openctemio/openctem-server` (`openctem-api` up to v0.22.x) |
| [`web/`](web/) | Next.js web console, and the platform console for platform administrators (same source, `console` build target) | `ghcr.io/openctemio/openctem-web`, `ghcr.io/openctemio/openctem-console` |
| [`skills/`](skills/) | Skills for AI applications that connect to the platform, with install steps per application | |
| [`deploy/allinone/`](deploy/allinone/) | API + web + platform console + gateway in one container (Postgres/Redis external) | `ghcr.io/openctemio/openctem` |

Released from their own repositories: [sensor](https://github.com/openctemio/sensor),
[sdk-go](https://github.com/openctemio/sdk-go), [ctis](https://github.com/openctemio/ctis),
[ci](https://github.com/openctemio/ci), [sast-rules](https://github.com/openctemio/sast-rules),
[helm-charts](https://github.com/openctemio/helm-charts),
[openctem-ansible](https://github.com/openctemio/openctem-ansible) and
[docs](https://github.com/openctemio/docs).

Engineering documentation: [`server/docs/`](server/docs/README.md), [`web/docs/`](web/docs/README.md),
the [repository map](server/docs/development/repositories.md) and
[CI/CD and releases](server/docs/development/ci-cd.md).

### License

OpenCTEM is under the [GNU General Public License v3.0](LICENSE). One folder differs: the text in
[`skills/`](skills/) is under the [Apache License 2.0](skills/LICENSE), so that anyone can copy it into
their own AI application.

### All-in-one image

`ghcr.io/openctemio/openctem` holds the API, the web apps and the gateway in one container. PostgreSQL
and Redis run outside it.

<details>
<summary>Command and settings</summary>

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

</details>

<details>
<summary>Releases and signatures</summary>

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

</details>

<details>
<summary>The API contract</summary>

`server/api/openapi/swagger.yaml` is generated from the Go handler annotations
(gated by `server/scripts/check-openapi.sh`), and the web wire types in
`web/src/lib/api/generated/api.types.ts` are generated from that file. Neither
is committed: run `make generate` after cloning or pulling (`make
generate-docker` needs only Docker). CI type-checks the web against the
contract a pull request produces, so a change to the API contract and the web
code that consumes it land in one pull request, and it posts the contract
changes (breaking changes, route gate changes) on the pull request.

</details>

<details>
<summary>History of this repository</summary>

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

</details>
