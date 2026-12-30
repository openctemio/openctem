# OpenCTEM skills

Short instructions that show an AI application how to work with [OpenCTEM](https://docs.openctem.io): which tool to ask, in which order, and what an empty answer means. They are plain text in the open [Agent Skills](https://agentskills.io/specification) format, without scripts.

| Skill | What it does | Needs OpenCTEM |
|---|---|---|
| `openctem-my-work-today` | Lists what you should work on now, most urgent first, and why | 0.36.4 or later |
| `openctem-check-cve` | Says where a CVE was found, whether a fix is known, and what was not checked | 0.36.4 or later |

Both only read. What an application may see is decided by OpenCTEM for every call, by your rights and the choices you made when you connected it, never by a skill. No measurement with real models exists yet: check important answers in OpenCTEM.

## Install

You need two things: the connection to your OpenCTEM, and this folder. OpenCTEM shows the same steps with your own address, and has this folder as a zip file, under Settings, Outside AI apps (MCP). That works without internet access.

- **Your address.** Wherever `https://openctem.example.com` stands below, put the address of your own OpenCTEM. Keep the ending `/api/v1/mcp`.
- **Sign-in.** Your browser opens OpenCTEM. You sign in, choose what the application may read, and allow it. There is no key to copy. If the page says that the application is not allowed, an administrator allows it under Settings, Outside AI apps (MCP).
- **This folder.** The commands below run in this folder, the one with `manifest.json`. Keep it: some applications read the skills from here.

"Tried" means that we ran the commands for the skills and for adding the address with that version. "Not tried" means that they follow the documentation of the application. The sign-in was not part of the trial, except for OpenCode.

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
claude plugin marketplace add ./
claude plugin install openctem@openctem
```

- The first command works in bash, zsh and PowerShell 7.3 or later. `mcp:read mcp:write` asks for whatever you may do yourself. On the sign-in page you choose that or less, down to reading only. Deleting, scanning, sending data out and changing many at once still wait for you.
- Update: replace this folder with the new one, then `claude plugin update openctem@openctem`.
- Remove the skills: `claude plugin uninstall openctem@openctem` and `claude plugin marketplace remove openctem`.
- Connected it before? It may do less than you: to change that, remove the connection, then add it again.
- Remove the connection: `claude mcp logout openctem` and `claude mcp remove --scope user openctem`.

### Claude on the web and desktop

1. Open Customize, Connectors, choose Add custom connector and paste `https://openctem.example.com/api/v1/mcp`. Then choose Connect. Claude calls this address from the internet, so an OpenCTEM that is only reachable inside your network does not work here.
2. Pack each folder in `skills/` as one zip file. Open Customize, Skills, choose Add, then Upload skill.

- Update: remove the skill there and upload the new one.
- Remove: in the same two places.

### Codex

```sh
codex mcp add openctem --url https://openctem.example.com/api/v1/mcp
codex plugin marketplace add ./
codex plugin add openctem@openctem
```

- `codex mcp add` opens the sign-in page, for reading only. To let it do what you may do, or to sign in again later, run `codex mcp login openctem --scopes mcp:read,mcp:write`.
- Update: replace this folder with the new one, then run the last command again.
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
copilot plugin marketplace add ./
copilot plugin install openctem@openctem
```

- It asks for reading only.
- Update: replace this folder with the new one.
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

3. Sign in. OpenCode can only read.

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
4. If nothing can be installed, tell the application to call the tool `get_guide` first. The connection gives it the same instructions, always of the version of your OpenCTEM. It also offers them as MCP prompts.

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

- `skills/`: the skills. The only source.
- `manifest.json`: name, version and the SHA-256 checksum of every file.
- `plugin.json`, `gemini-extension.json`, `.claude-plugin/`, `.agents/`: package files for the applications, generated from the same source.
- [LICENSE](LICENSE): Apache License 2.0, for this folder only.

Changes are made in the [main repository of OpenCTEM](https://github.com/openctemio/openctem), in the folder `server/internal/app/skillpack/files`. A copy of this folder elsewhere is only a copy: please send corrections there.
