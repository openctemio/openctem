# OpenCTEM skills

Short instructions that show an AI application how to finish the daily work with security findings: check every one until none is left, fix them, look into a system, write the report. They say which tool to ask, in which order, which evidence a judgement needs, when to stop, and what stays with a person. They are plain text in the open [Agent Skills](https://agentskills.io/specification) format, without scripts.

## Quick start

In Claude Code, from any folder:

```sh
claude plugin marketplace add openctemio/skills
claude plugin install openctem@openctem
```

Then [connect your OpenCTEM](#install). Codex, Copilot and other applications are there too.

## The skills

| Skill | In Claude Code | You say, for example | May change |
|---|---|---|---|
| `openctem-my-work-today` | `/openctem:my-work-today` | "What needs me today?" | Nothing |
| `openctem-verify-findings` | `/openctem:verify-findings` | "Check all findings assigned to me until none is left" | Comments, confirmed findings, requests |
| `openctem-fix-findings` | `/openctem:fix-findings` | "Fix my findings in this repository" | Your code, comments, reported fixes, requests |
| `openctem-check-cve` | `/openctem:check-cve` | "Do we have CVE-2026-0001?" | Nothing |
| `openctem-check-assets` | `/openctem:check-assets` | "What is shop.example.com, and was it scanned?" | Nothing |
| `openctem-write-findings` | `/openctem:write-findings` | "Write up what I found as a pentest finding" | New drafts or tickets |
| `openctem-weekly-report` | `/openctem:weekly-report` | "How did last week go?" | Nothing |
| `openctem-setup` | `/openctem:setup` | "Why can I not see this finding?", "Set it up for our Jira project" | One settings file |

You do not need the command: the application starts the skill that fits your sentence. Copied by hand into Claude Code, a skill keeps its long name, for example `/openctem-verify-findings`.

You can write in any language. The answer comes in yours.

## With OpenCTEM, with Jira, or with both

| Connected | What works |
|---|---|
| [OpenCTEM](https://docs.openctem.io) 0.38.2 or later, and 0.38.5 to check and fix findings | Everything, with the evidence of scans, the inventory, the coverage and the approvals |
| Only Jira, through the MCP connector of Atlassian | The work on tickets: check, fix, write up, report. There is no scan evidence, no inventory and no scope check behind a ticket, so "not enough data" comes more often |
| Both | OpenCTEM holds the truth about a finding and nothing is written twice. Tickets that OpenCTEM does not know are done in Jira |

For Jira every project has its own names for statuses, types and fields. Say "Set it up for our Jira project" once: the skill `openctem-setup` reads the names, asks you what they mean, and writes one small file, `ctem-config.json`.

## More than one organization

One connection to OpenCTEM is one organization. If you work for several, connect each one, and name the organization in your request. Without a name the skills tell the application to answer a question for each organization apart, and to ask you before a change.

One connection to Jira can see several sites. Keep one settings file for each organization, each in its own folder or project. It holds the OpenCTEM organization, the Jira site and the project that belong together, so that the application does not have to guess.

The skills lower the risk of a change in the wrong place, they do not remove it: for a short request an application often starts no skill. Read the name of the organization in the answer.

## What an application may do

A skill gives no rights. OpenCTEM and Jira decide for every call what the application may see and change: at most what you may do yourself, and less if you chose so when you connected it. A change you ask for is made at once, in your name. OpenCTEM says when somebody has to approve it. The application never approves a request.

Applications make mistakes. Read a result before you act on it, above all a "false positive".

**Never paste a key, password or token into a conversation.** The skills tell the application not to repeat it, not to use it, and to send you to delete it. They cannot promise it:

- What you typed is already with the application and the company that runs the model. Only deleting the key helps.
- An application reads the text of a skill when it starts one, and for a pasted key it often starts none. Then only the short description of `openctem-setup` says it, and only if the application shows descriptions to the model.
- Newer versions of OpenCTEM also say it when an application connects, with or without skills. OpenCTEM 0.38.2 does not, and the connector for Jira does not.

## Install

You need two things: the connection to your OpenCTEM, and this folder. Only Jira? Add the Atlassian connector of your application instead of the address below, and install the skills in the same way. OpenCTEM shows the same steps with your own address, and has this folder as a zip file, under Settings, Outside AI apps (MCP). That works without internet access.

- **Your address.** Wherever `https://openctem.example.com` stands below, put the address of your own OpenCTEM. Keep the ending `/api/v1/mcp`.
- **Sign-in.** Your browser opens OpenCTEM. You sign in, choose what the application may read, and allow it. There is no key to copy. If the page says that the application is not allowed, an administrator allows it under Settings, Outside AI apps (MCP).
- **This folder.** Commands with `./` run in this folder, the one with `manifest.json`. Keep it: some applications read the skills from here.

"Tried" means that we ran the commands for the skills and for adding the address with that version. "Not tried" means that they follow the documentation of the application. For Codex and Copilot CLI the trial added the skills from the folder; adding them by name follows their documentation. The sign-in was not part of the trial, except for OpenCode.

| Application | Tried |
|---|---|
| [Claude Code](#claude-code) | 2.1.358 |
| [Claude on the web and desktop](#claude-on-the-web-and-desktop) | Not tried |
| [Codex](#codex) | 0.180.0 |
| [Cursor](#cursor) | Not tried |
| [VS Code and Copilot CLI](#vs-code-and-copilot-cli) | Copilot CLI 1.0.129; VS Code not tried |
| [Gemini CLI](#gemini-cli) | 0.74.1 |
| [OpenCode](#opencode) | 1.19.6 |
| [Kiro](#kiro) | Not tried |
| [goose](#goose) | 1.64.0, the skills only |
| [Another application that reads the open format](#another-application-that-reads-the-open-format) | See there |
| [Your own AI agent](#your-own-ai-agent) | Not tried |

### Claude Code

```sh
claude mcp add-json --scope user openctem '{"type":"http","url":"https://openctem.example.com/api/v1/mcp","oauth":{"scopes":"mcp:read mcp:write"}}'
claude mcp login openctem
claude plugin marketplace add openctemio/skills
claude plugin install openctem@openctem
```

The last two commands add the skills. They work in any folder and need no account.

- The first command works in bash, zsh and PowerShell 7.3 or later. `mcp:read mcp:write` asks for whatever you may do yourself. On the sign-in page you choose that or less, down to reading only. A change you ask for is made at once. Only deleting for good and widening what is scanned wait for you. You can have every change ask you first.
- A very long list, and the application cannot wait for a limit of the server: put `/loop` before your sentence, for example `/loop Check all findings assigned to me until none is left`. It goes on while the session is open.
- Update: `claude plugin marketplace update openctem`, then `claude plugin update openctem@openctem`, and start Claude Code again. From 2.8.0 on the commands are shorter: `/openctem:verify-findings`, no longer `/openctem:openctem-verify-findings`.
- Without internet access, or from the zip file: open a terminal in the folder with `manifest.json` and use `claude plugin marketplace add ./` instead. "Marketplace file not found" means that you are in another folder.
- Remove the skills: `claude plugin uninstall openctem@openctem` and `claude plugin marketplace remove openctem`.
- Connected it before? It may do less than you: to change that, remove the connection, then add it again.
- Remove the connection: `claude mcp logout openctem` and `claude mcp remove --scope user openctem`.

### Claude on the web and desktop

1. Open Customize, Connectors, choose Add custom connector and paste `https://openctem.example.com/api/v1/mcp`. Then choose Connect. Claude calls this address from the internet, so an OpenCTEM that is only reachable inside your network does not work here.
2. Pack each folder in `skills/` as one zip file. Open Customize, Skills, choose Add, then Upload skill. If your sidebar shows Plugins instead of Customize, choose Plugins, Add, Upload plugin, and give this whole folder as one zip file.

- Update: remove the skill there and upload the new one.
- Remove: in the same two places.

### Codex

```sh
codex mcp add openctem --url https://openctem.example.com/api/v1/mcp
codex plugin marketplace add openctemio/skills
codex plugin add openctem@openctem
```

- `codex mcp add` opens the sign-in page, where you choose how much it may do. To sign in again later, run `codex mcp login openctem --scopes mcp:read,mcp:write`.
- Update: `codex plugin marketplace upgrade openctem`, then run the last command again.
- From the zip file or without internet: in the folder with `manifest.json`, use `codex plugin marketplace add ./` instead.
- Remove the skills: `codex plugin remove openctem@openctem` and `codex plugin marketplace remove openctem`.
- Remove the connection: `codex mcp remove openctem`.

### Cursor

1. Add this to `~/.cursor/mcp.json`. Cursor offers the sign-in when it first connects.

   ```json
   {"mcpServers": {"openctem": {"url": "https://openctem.example.com/api/v1/mcp"}}}
   ```

2. [Copy the skills](#copy-the-skills) to `~/.agents/skills`.

- Update and remove: see [Copy the skills](#copy-the-skills). Take the entry out of `mcp.json` to remove the connection.

### VS Code and Copilot CLI

Copilot CLI:

```sh
copilot mcp add --transport http openctem https://openctem.example.com/api/v1/mcp
copilot plugin marketplace add openctemio/skills
copilot plugin install openctem@openctem
```

- Update: `copilot plugin update openctem`.
- From the zip file or without internet: in the folder with `manifest.json`, use `copilot plugin marketplace add ./` instead.
- Remove the skills: `copilot plugin uninstall openctem@openctem` and `copilot plugin marketplace remove openctem`.
- Remove the connection: `copilot mcp remove openctem`.

VS Code:

1. Add this to `~/.copilot/mcp-config.json`, then choose Authenticate in the actions of the server.

   ```json
   {"mcpServers": {"openctem": {"type": "http", "url": "https://openctem.example.com/api/v1/mcp", "tools": ["*"]}}}
   ```

2. Run "Chat: Install Plugin from Source" from the command palette and choose this folder.

- Update: replace this folder, then `/plugin update openctem` in the chat.
- Remove: `/plugin uninstall openctem` in the chat, and take the entry out of `mcp-config.json`.

### Gemini CLI

1. Add this to `~/.gemini/settings.json`:

   ```json
   {"mcpServers": {"openctem": {"httpUrl": "https://openctem.example.com/api/v1/mcp", "oauth": {"enabled": true, "scopes": ["mcp:read", "mcp:write"]}}}}
   ```

2. Add the skills:

   ```sh
   gemini extensions install .
   ```

Then start `gemini` and type `/mcp auth openctem` to sign in. If the sign-in is refused, ask an administrator to register Gemini CLI under Settings, Outside AI apps (MCP), and put the id into the settings as OpenCTEM shows it.

- Update: replace this folder with the new one, then `gemini extensions update openctem`.
- Remove the skills: `gemini extensions uninstall openctem`.
- Remove the connection: `gemini mcp remove --scope user openctem`.

### OpenCode

1. Ask an administrator to register OpenCode under Settings, Outside AI apps (MCP), Applications, with the return address `http://127.0.0.1:19876/mcp/oauth/callback`, and to give you the client id.
2. Add this to `~/.config/opencode/opencode.jsonc`, with that id in place of `CLIENT_ID`.

   ```json
   {"mcp": {"openctem": {"type": "remote", "url": "https://openctem.example.com/api/v1/mcp", "oauth": {"clientId": "CLIENT_ID"}}}}
   ```

3. Sign in.

   ```sh
   opencode mcp auth openctem
   ```

Then [copy the skills](#copy-the-skills) to `~/.agents/skills`.

- Update and remove: see [Copy the skills](#copy-the-skills).
- Remove the connection: `opencode mcp logout openctem`, then take the entry `openctem` out of `~/.config/opencode/opencode.jsonc`.

### Kiro

```sh
kiro-cli mcp add --name openctem --url https://openctem.example.com/api/v1/mcp
```

In the Kiro editor add the same address to `~/.kiro/settings/mcp.json`. Kiro opens the sign-in when it connects. Then [copy the skills](#copy-the-skills) to `~/.kiro/skills`.

- Update and remove: see [Copy the skills](#copy-the-skills). Take the entry out of `mcp.json` to remove the connection.

### goose

1. Run `goose configure`, choose Add Extension, then Remote Extension (Streamable HTTP), and enter the name `openctem` and `https://openctem.example.com/api/v1/mcp`. goose opens the sign-in when it connects.
2. [Copy the skills](#copy-the-skills) to `~/.agents/skills`. `goose skills list` shows them.

- Update and remove: see [Copy the skills](#copy-the-skills). Remove the connection with `goose configure`.

### Another application that reads the open format

Any application that reads Agent Skills and connects to an MCP server over HTTP can use them:

1. Add an MCP server with the address `https://openctem.example.com/api/v1/mcp` and the transport "streamable HTTP". The application must support the OAuth sign-in of MCP; it finds the sign-in page by itself.
2. [Copy the skills](#copy-the-skills) to the folder the application reads. Many read `~/.agents/skills` for all your work, or `.agents/skills` in a project. An application that installs plugins may take this folder as a whole: `plugin.json` follows the open [Agent Plugins](https://agent-plugins.org) format.
3. If it wants one skill per file, pack each folder in `skills/` as a zip file.
4. If nothing can be installed, tell the application to call the tool `get_guide` first. The connection gives it the same instructions, always of the version of your OpenCTEM. It also offers them as MCP prompts. Put this into the instructions of the application, for example its `AGENTS.md`:

   > One OpenCTEM connection is one organization. Call about_connection before the first answer or change and name the organization. Several connections: keep them apart, and ask me which one before a change. If the organization is not the one I named or we used before, change nothing and ask.

- Update and remove: see [Copy the skills](#copy-the-skills).

### Your own AI agent

| Built with | Skills | Connection |
|---|---|---|
| Claude Agent SDK | Copy them to `.claude/skills` of the project | `mcpServers` with `type` `http` and the address |
| Microsoft Agent Framework | `SkillsProvider.from_paths` (Python) or `AgentSkillsProvider` (.NET) with the path of `skills/` | Its MCP client with the address |
| LangChain Deep Agents | `skills` of `create_deep_agent` with the path of `skills/` | Its MCP adapter with the address |
| OpenAI API | Upload each skill as a zip file to `/v1/skills` | The `mcp` tool with the address as `server_url` and an access token as `authorization` |

A person signs in once for the agent. For a job with nobody at the keyboard, create an API key in OpenCTEM and keep it in the secret store of the job, never in a prompt, a skill or a command.

## Copy the skills

In this folder:

```sh
mkdir -p ~/.agents/skills
cp -R skills/. ~/.agents/skills/
```

Claude Code reads `~/.claude/skills` instead. On Windows copy the folders inside `skills` with the file manager.

- Update: delete the folders whose names start with `openctem-` there, then copy again.
- Remove: delete them.

Use one way per application, the plugin or the copy, or it lists every skill twice.

## What is in this folder

- `skills/`: the skills. Each one is complete and works alone.
- `claude-code/`: the same skills for Claude Code, with the short names, generated from `skills/`. Do not copy them to another application.
- `manifest.json`: name, version and the SHA-256 checksum of every file.
- `plugin.json`, `gemini-extension.json`, `.claude-plugin/`, `.agents/`, `.github/plugin/`: package files for the applications, generated.
- [LICENSE](LICENSE): Apache License 2.0, for this folder only.

OpenCTEM holds a copy of these files and hands them out itself. The source repository of the skills holds more: the shared texts, the checks and the trials. Its file `CONTRIBUTING.md` says how to change a skill.
