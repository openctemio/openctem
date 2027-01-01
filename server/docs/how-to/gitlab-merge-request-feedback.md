# Post the CI gate to GitLab merge requests

OpenCTEM can set the **OpenCTEM gate** commit status on each CI run's commit
and keep one note on the merge request (RFC-077). It uses a GitLab **group
access token** you create; no OpenCTEM-side app is needed.

## 1. Create the token in GitLab

In the top-level group (or the subgroup that holds the projects):
**Settings > Access tokens > Add new token**

| Field | Value |
|---|---|
| Name | `OpenCTEM` |
| Role | **Developer** (enough to set commit statuses and write notes) |
| Scopes | **api** (GitLab has no narrower scope that can set a commit status) |
| Expiration | your policy; OpenCTEM shows the date |

The token belongs to a bot user that is a member of that group only, so it
reaches only that group's projects.

## 2. Connect it in OpenCTEM

An owner or administrator: **CI/CD > Pull request feedback >
Connect GitLab group**, enter the GitLab address (empty for gitlab.com; a
host, a port and a path such as `example.com/gitlab` for a self-managed one), the
group path and the token, and confirm with the second factor.

- **Host** is the host name, with its port when it is not 443
  (`gitlab.example.com:8443`); `https://` and a trailing `/` are dropped. For a
  GitLab served under a path enter the path too (`example.com/gitlab`).
- **Group path** is the full path of the group the token belongs to
  (`acme/platform` for a subgroup).
- The platform calls the GitLab API from its own network through its
  outbound-request guard: a GitLab on a private address needs its range
  opened by a platform administrator (console **System > Private networks**),
  and its certificate must be trusted by the API.

OpenCTEM checks with GitLab that the token is active, has the `api` scope,
acts as a bot user (a group or project access token; a person's own token is
refused, so the gate never posts as a person) and that the bot is a direct
member of the group, then stores it encrypted with the
application key. The token is never shown again or returned by the API;
**Disconnect** deletes it.

## 3. Make it required

The status is named **OpenCTEM gate**. With **Settings > Merge requests >
Pipelines must succeed** on, a failed external status blocks the merge.
GitLab Ultimate's **status checks** can also require it by name.

## What it posts

- a commit status `success` or `failed` on the run's commit. For a merge
  request run, only when the run judged the merge request as it stands:
  - a merge request pipeline on the head: the commit is the merge request's
    current head as GitLab reports it;
  - a merged results pipeline (`refs/merge-requests/<n>/merge`), whose commit
    is the merge of the head into the target: the pipeline is the merge
    request's head pipeline and its commit is the run's. The status is
    attached to that pipeline, which is the one the merge request shows.
  - Merge train pipelines (`/train`) are not decorated yet;
- one note on the merge request, updated in place by later runs of the same
  pipeline. A merge request that is already closed or merged gets no note
  (the commit status still records the verdict); the run's detail says so.
  The note lists the problems that must be fixed, then the other new ones,
  each with what it is, where, how to fix it and a link, as in the
  [GitHub comment](github-app.md#what-the-comment-says).

GitLab's CI ID token of a merge request pipeline names the merge request's
source branch, not the merge request. OpenCTEM finds the merge request by
asking GitLab for the pipeline the token signs (`pipeline_id`, read with the
connected token): the merge request is the one GitLab files that pipeline
under, and only when the pipeline is on the run's commit and GitLab reports
it was started by a merge request (`source: merge_request_event`). Nothing the job
sends chooses it. The same lookup gives the merge request's target branch,
which the gate compares the findings with. A merge request pipeline never
counts as a run of the default branch, even when its source branch (for
example a fork's) has the default branch's name.

The connection also gives each project's real default branch (read from
GitLab when a run's token is exchanged, reused for an hour): a project whose
default branch is `master` or `trunk` is judged against it even when the
trust configuration says `main`. The answer is recorded on the repository
(audited) and replaces a default branch OpenCTEM inferred from earlier scans or
imported; a default branch an administrator set on the repository is kept and
GitLab is not asked. Each API process reuses an answer for an hour, so a
default branch changed in GitLab is picked up within the hour. When GitLab does not answer within two
seconds, the trust configuration's default branch is used for that run.

Scanner text is escaped (including GitLab reference characters such as `%`,
`$`, `#`, `!`, `~` and `&`, and `:`), so a finding title never links to
another issue, milestone or snippet, never renders as math and never mentions
anybody. No secret appears.

## When nothing appears on the merge request

The run's detail in OpenCTEM shows why its feedback was not posted:

| Detail | Fix |
|---|---|
| GitLab answered 401 | the token expired or was revoked: create a new group access token and connect the group again |
| GitLab answered 403 | the token needs the **api** scope and at least the **Developer** role in the group |
| GitLab answered 404 | the project is not in the connected group (or a subgroup of it), or was moved out of it |
| no GitLab connection for this group | connect the group (or a parent group) that holds the project |
| the merge request has newer commits | nothing to do: the merge request's latest pipeline posts its own result |
| commit status only: the merge request is closed (or merged) | nothing to do: closed and merged merge requests get no note |
| two GitLab connections on this host under different paths hold this project | two instances share a host (for example `example.com/a` and `example.com/b`) and both connections cover the project's group: remove the connection that does not serve it. A run whose token issuer names the instance's path uses the connection with that exact address |

Rate limits (429) and GitLab server errors are retried with a growing delay
for up to a day after the run.

A self-managed GitLab is reached over HTTPS at the address you enter: a
host name, a port if it is not 443, and the path when the instance is served
under one (for example `example.com:8443/gitlab`; a pasted `/api/v4` is
dropped). OpenCTEM trusts the certificate authorities of its
server's system store: a GitLab with a certificate from a private
authority needs that authority added to the server's trust store
(`SSL_CERT_FILE` or the image's CA bundle), and a GitLab on a private
network needs the instance administrator to allow its private range in the
console's outbound network settings (private ranges are refused by default).

