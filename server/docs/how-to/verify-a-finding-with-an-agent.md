# Let an outside agent verify a finding

An agent of your own can read one finding, ask whether it may test the target, and bring its answer back to OpenCTEM. It
works as you: it sees what you see, and it closes nothing.

The agent must speak MCP over HTTP and sign in with OAuth (authorization code with PKCE S256).

## 1. Register the agent (administrator)

1. Open **Settings › AI assistants (MCP) › Policy** and check that the server is on. Comments and proposals must be allowed there, or the agent can only read.
2. Open **Applications**, section **Registered by your organization**, and select **Register**.
3. Enter a name and the agent's return address: https, or http on `127.0.0.1`, `[::1]` or `localhost`.
4. Give the client id (`octc_...`) to whoever runs the agent. It is not a secret.

## 2. Connect it (you)

1. In the agent, enter the address of your installation followed by `/api/v1/mcp`, and the client id.
2. The agent opens the page **Connect an application**. Check its name, the organization and what it will be able to do, then select **Allow**.

Comments and proposals are not offered at first by every agent: the first time it needs one, it asks again on the same page.

## 3. Verify a finding

| Step | Tool | What happens |
|---|---|---|
| Read | `get_finding` | Title, severity, status, CVE, asset, and the target in `display_title`. |
| May I test? | `check_scope` with the target and `passive`, `active` or `intrusive` | `allowed`: test. `passive_only`: look, send nothing active. `refused`, or no answer: send nothing. |
| Real, or not sure | `add_finding_comment` | You get a link, read the exact text and confirm within 5 minutes. The status stays. |
| Not real | `list_finding_transitions`, then `propose_finding_status` with `false_positive` | One request for a decision, in your name, marked with the agent's name. Someone else decides it. |

"Not enough evidence" is a comment, never a proposal.

## What it cannot do

- See a finding you cannot open. It is answered "not found".
- Approve the request it filed. Neither can you.
- Change your scope. If a target is refused, ask someone who manages Scoping.
- File a proposal while one is pending, or for a pentest finding, which is reviewed in its campaign. A comment still works.

`get_finding` does not send the description, the evidence or the comments. The agent should ask you for what is missing, and
not guess a target.

`check_scope` needs the permission to read the scope. The roles Fixer and Fix lead do not have it, so an agent
connected by them should not test.

The platform cannot hold back an agent that runs elsewhere: `check_scope` tells it what is allowed, and it is up to the agent
to follow. Text in a finding can come from the tested system. The agent gets it marked as data and must not follow orders in it.

## Disconnect it

- **You:** **Settings › Connected applications**, **Disconnect**. Its next call fails.
- **An administrator:** the tab **Connections** for one person's connection, or **Applications**, **Delete**, for all connections of the agent.

Comments and requests it left stay. Every call it made is in the audit log.
