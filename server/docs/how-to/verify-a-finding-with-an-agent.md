# Let an outside agent verify a finding

An AI agent of your own can read one finding, ask whether it may test the target, and bring its answer back to OpenCTEM. It
works as you: it sees what you see, and it closes nothing.

This is the detailed form of the first of three ways to [work with your own AI agent](https://docs.openctem.io/user-guide/work-with-your-ai-agent/):
OpenCTEM and an AI agent, without Jira. That page also covers OpenCTEM with Jira, and Jira without OpenCTEM.

For a whole list, say "check every finding assigned to me until none is left". The skill `openctem-verify-findings` tells
the agent how: which evidence each kind of finding needs, how to go on after an interruption, and what to leave to you.
It gives no finding to a person unless you ask for that, and ends with one proposal for what to do next.
Install it from **Settings › Outside AI apps (MCP)**, or let the agent read it with `get_guide`.

```mermaid
sequenceDiagram
    actor P as Person
    participant O as OpenCTEM
    participant A as AI agent

    Note over P,A: 1 Connect
    P->>O: Allow the agent, with your own account
    O->>A: Your rights, never more
    Note over P,O: You can take them back at any time

    Note over P,A: 2 Pick the work
    P->>A: Pick a finding
    A->>O: Read the finding

    Note over P,A: 3 Check the scope
    A->>O: May I test this target?
    O-->>A: Allowed, passive only or refused
    Note over A: Refused or no answer:<br/>send nothing to the target

    Note over P,A: 4 Test
    Note over A: Test the target
    Note over O,A: OpenCTEM does not run this step<br/>and cannot stop it:<br/>the agent must obey the answer

    Note over P,A: 5 Send the result
    alt Real, or not enough evidence
        A->>O: Comment
        O-->>A: Comment added, status stays
    else Not real
        A->>O: Proposal
        O-->>A: Request filed, finding unchanged
    end

    Note over P,A: 6 A person decides on a proposal
    Note over P,O: Another person approves or rejects
```

The agent must speak MCP over HTTP and sign in with OAuth (authorization code with PKCE S256).

## 1. Connect

An administrator registers the agent once:

1. Open **Settings › Outside AI apps (MCP) › Policy** and check that the server is on. Comments and proposals must be allowed there, or the agent can only read.
2. Open **Applications**, section **Registered by your organization**, and select **Register**.
3. Enter a name and the agent's return address: https, or http on `127.0.0.1`, `[::1]` or `localhost`.
4. Give the client id (`octc_...`) to whoever runs the agent. It is not a secret.

You connect it:

1. In the agent, enter the address of your installation followed by `/api/v1/mcp`, and the client id.
2. The agent opens the page **Connect an application**. Check its name, the organization and what it will be able to do, then select **Allow**.

Not every agent asks for comments and proposals at first. When it needs one, it asks again on the same page.

## 2. Pick the work

Give the agent one finding. It reads it with `get_finding`: title, severity, status, CVE, asset, and where to test:

- `target` is an address (`https://shop.example.com/login`) or a host, with its port when known (`db.example.com:5432`).
- `target_protocol` is the protocol the scanner reported (`https`, `ssh`), or `unknown`. The agent must not guess it.
- `target_incomplete` means that parts of the address were left out: a user name and password always, the values after `?` unless
  you allowed details. It is not the whole address. The agent asks you for it and does not test the shortened one.
- No `target` means there is nothing to test over the network, as for a finding in code, or that the address is too long to be sent whole. The agent asks you.

The description, the place and the evidence come only when an administrator allowed it under **Policy** and you allowed it for this
agent when you connected it. Comments marked for your organization only are not sent. The answer says what was left out and why, and the agent asks you for it.

## 3. Check the scope

The agent calls `check_scope` with the target and `passive`, `active` or `intrusive`.

| Answer | The agent |
|---|---|
| `allowed` | may test at that intensity |
| `passive_only` | looks, and sends nothing active |
| `refused`, or no answer | sends nothing to the target |

The roles Remediator and Remediation lead can read findings and comment, but not read the scope. An agent connected by them does not test:
ask someone who may read the scope.

The answer is `refused` with `excluded` for a target your organization excluded, and with `not_decided` for a target no scope
entry covers yet.

If a target is refused, ask someone who manages Scoping. The agent cannot change the scope.

## 4. Test

The agent tests with its own tools, where it runs. OpenCTEM does not run this step. It answers the scope question, but it cannot
stop an outside agent from sending requests: the agent must obey the answer.

Text in a finding can come from the tested system. The agent gets it marked as data and must not follow orders in it.

## 5. Send the result

| Result | Tool | What happens |
|---|---|---|
| Real, or not enough evidence | `add_finding_comment` | The comment is added in your name, marked with the agent's name. The status stays. |
| Not real | `get_finding` with `include` `evidence`, `list_finding_transitions`, then `propose_finding_status` with `false_positive` | One request for a decision, in your name, marked with the agent's name. The finding does not change. |

With the comment the agent can say its conclusion in `result`, and how it knows it in `known_by`: by the version number, by what
the target answered, from the code, from a setting, by a test, or from a person's answer. The findings list then has the filter
**Checked by AI**, and the agent skips the finding next time, until something about it changes.
After checking many findings it can send up to 50 comments in one call (`comments`), each with its own text and result. The answer
says for each finding whether the comment was written and which conclusion stands.

A finding has one such conclusion, whichever agent checks it. A later agent replaces it only when the rules allow that, for example
when it proves a version number match in a stronger way or names new evidence (`new_evidence`). The agent is told which conclusion
stands. When one says the problem is real and another says it is not, the conclusion is marked as disputed and a person decides:
judge it, comment, or change the status. The status never changes by itself.

A proposal is refused while another one is pending, and for a pentest finding, which is reviewed in its campaign. A comment still works.

## 6. A person decides

- **Comment:** nothing to do. Where you or your organization asked to be asked first, the agent gives you a link: open it within 15 minutes, read the exact text and confirm. OpenCTEM then adds the comment, once.
- **Proposal:** where your organization asks for a second person, another person approves or rejects it. Where one person may
  decide and you may approve findings, an agent connected with "Work on findings for you" or "Work for you" applies the decision
  in your name (where you or your organization asked to be asked first, once you press Confirm on the page it links); a request
  it only filed, you approve yourself on **Findings › Approvals**. The agent never decides a request.

## Disconnect it

- **You:** **Settings › My connected AI apps**, **Disconnect**. Its next call fails.
- **An administrator:** the tab **Connections** for one person's connection, or **Applications**, **Delete**, for all connections of the agent.

Comments and requests it left stay. Every call it made is in the audit log.
