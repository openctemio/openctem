# Connect your AI over MCP

Open **Settings, Outside AI apps (MCP)**, tab **Connect**, and answer one question: what do you want to connect? The page then shows
only the steps of that answer, with the address of your installation filled in. This page holds the same steps.

The address is always `https://<your installation>/api/v1/mcp`, with the whole path. The AI works as the person who connects
it and reads what that person may read in the console, never more. This is checked at every call: when the person's role
changes, so does the connection.

That person must also be on the list **Settings, Who can use AI**. Until an owner or administrator adds them, the
sign-in page offers no **Allow** and names whom to ask. An application connected before gets no answers
(`403 AI_ACCESS_REQUIRED`). The tab **Connect** says so when it is you.

## A ready-made AI application

Claude, Codex, Cursor, VS Code and others: choose the application, run the command shown, sign in, choose **Allow**. Then add
the skills. The page says which applications we have tried.

The skills come by name from [github.com/openctemio/skills](https://github.com/openctemio/skills), with no account:

```sh
# Claude Code
claude plugin marketplace add openctemio/skills
claude plugin install openctem@openctem

# Codex
codex plugin marketplace add openctemio/skills
codex plugin add openctem@openctem

# Copilot CLI
copilot plugin marketplace add openctemio/skills
copilot plugin install openctem@openctem
```

The page shows the commands for Gemini CLI, VS Code, Cursor, OpenCode, Kiro and others, and the commands to update and
remove. For a computer without internet access, download the file on the page, unpack it and follow the steps under
**Without internet access**.

The page asks where the application runs. On **this computer**, the browser returns to the application by itself. On **another
machine**, see the next section.

### The application runs on another machine

A virtual machine, a machine you reach over SSH, or a container: the browser on the computer you sit at cannot return the
sign-in to it. The steps for this were run with Claude Code 2.1.358, Codex 0.180.0 and OpenCode 1.19.6. For the others, the page
says that we have not tried them; use Claude Code on that machine.

After **Allow** the browser goes to `localhost`, which is the computer the browser runs on, while the application waits on the
other machine. The permission page says so too: open "Is the application on another machine?" above **Allow**.

1. **Check that machine.** Only the sign-in needs a browser; afterwards that machine calls OpenCTEM itself. On it, run:

   ```sh
   curl -sS -o /dev/null -w '%{http_code}\n' https://openctem.example.com/.well-known/oauth-protected-resource/api/v1/mcp
   ```

   `200`: go on. `Could not resolve host`: the machine cannot reach the installation. `SSL certificate problem`: it does not trust
   your installation's own certificate. Copy it over from the computer you sit at, then name it on that machine and open its
   terminal again (Codex: `SSL_CERT_FILE`):

   ```sh
   scp openctem-platform-ca.pem you@that-machine:
   echo 'export NODE_EXTRA_CA_CERTS=~/openctem-platform-ca.pem' >> ~/.bashrc
   ```
2. **Sign in.** For Claude Code the page shows four ways side by side:

   | Way | When |
   |---|---|
   | Paste the address | Works everywhere, with nothing to prepare |
   | Through SSH | Nothing to paste; you need SSH to that machine |
   | On that machine itself | It has its own screen and browser |
   | With a code | Needs npm and a way to the internet. Not shown where your organization does not allow it |

   **Paste the address.** It needs a terminal you can type into, such as one opened with `ssh -t` or `docker exec -it`:

   ```sh
   claude mcp add-json --scope user openctem '{"type":"http","url":"https://openctem.example.com/api/v1/mcp","oauth":{"scopes":"mcp:read mcp:write"}}'
   claude mcp login openctem --no-browser
   ```

   Open the link on the computer you sit at and choose **Allow**. The next page does not load, and that is right. Copy its
   whole address and paste it into the terminal within 1 minute. Send that address to nobody: it holds your sign-in code.
   Claude already runs there with openctem added? In it, type `/mcp`, choose openctem, then **Authenticate**, and paste the
   address the same way.

   **Through SSH.** Connect with `ssh -L 33418:127.0.0.1:33418 you@that-machine`. If openctem is already added there, run
   `claude mcp remove --scope user openctem` first. Then run the commands above with `"callbackPort":33418,` in front of
   `"scopes"`.

   **On that machine itself.** Run `claude mcp login openctem` without `--no-browser` and choose **Allow** in the browser
   there.

   **With a code.** The bridge `mcp-remote` prints a code that you type in the browser.

Codex: `codex mcp login openctem --no-browser --scopes mcp:read,mcp:write`, the same way. It does not show what you paste, and your
OpenCTEM server must be able to read `chatgpt.com`. OpenCode cannot take a pasted address: connect with
`ssh -L 19876:127.0.0.1:19876 you@that-machine`, then run `opencode mcp auth openctem` in that session.

The address of your installation is `http://localhost`? Then it exists only on its own machine. Show it to the other one with
`ssh -R 8080:127.0.0.1:8080 you@that-machine`, with your port, and keep that session open.

### How much it may do

The command for Claude Code asks for `mcp:read mcp:write`: whatever you may do yourself. On the sign-in page you choose how much of
it the application gets: whatever you may do, work on findings (confirm, start, assign, fix tasks, re-checks), reading,
commenting and proposing, or reading only. An application that nobody vouches for starts at reading only. The page never offers more
than your role and your organization allow.

It makes changes at once, in your name: you do not open a page or press anything. The history of each finding names you and the
application, and you can change back what it changed. A ticket that was sent and a scan that was started cannot be recalled.

Marking a finding as the duplicate of another one is the exception: it cannot be undone, so the application always asks you first.
The page shows both findings of each pair, grouped by the one that stays, and one press confirms up to 50 pairs.

To be asked first, tick **Ask me before each change** on the sign-in page, or switch **Ask before each change** on for the
application under **Settings, You, AI apps**. Your organization can do it for everybody under **Settings, AI, When AI has to
ask**: ask before every change, read only, or one kind of work set differently. Deleting for good and widening what is scanned
always ask. Administration, decisions on other people's requests and secrets stay on the pages.

When a change waits for you, the application gets one link and is told to say once who wants to be asked: your own switch, your
organization, or the kind of change. Where it is your own switch, the confirmation page links to it too. Your own connections
have the same switch on **Settings, Outside AI apps (MCP)**, tab **Connections**; for somebody else's connection only that
person changes it.

When a change to many findings waits for you, the page lists them with a tick box each, and the button says how many it
confirms. Findings that are critical or known to be exploited, and would close without a fix, start unticked. A finding you
leave unticked is not changed, and the result says it was not chosen.

When you connect the same application again, the box on the sign-in page starts as your last connection of it was. Tick or
clear it: what the page shows when you allow it is what counts, and the warning above the box says which it will be. Older
connections keep their own setting.

An application whose settings name nothing asks for what OpenCTEM offers, which includes `mcp:write`, so you get the same choice.
A connection never gets more by itself: one that was allowed for reading only, for example with an earlier command of this page,
keeps reading only and shows no tool that changes something. To change that, remove the connection and add it again:

```sh
claude mcp logout openctem
claude mcp remove --scope user openctem
claude mcp add-json --scope user openctem '{"type":"http","url":"https://openctem.example.com/api/v1/mcp","oauth":{"scopes":"mcp:read mcp:write"}}'
claude mcp login openctem
```

The first command also ends the old connection in OpenCTEM, and so does **Clear authentication** before **Authenticate** in
Claude Code; **Re-authenticate** leaves it. Without one of them, the old one stays in the list of your connected applications
until you disconnect it or it can no longer be used. A connection that was not used since you connected that application again
is folded under the newest one, as "earlier connections, not used since"; open it to see when each was used and to disconnect it.

The commands are for bash, zsh and PowerShell 7.3 or later. Codex: `codex mcp login openctem --scopes mcp:read,mcp:write`.

### Does it need a public address?

It depends on where the application calls from. The browser you sign in with does not decide it.

| Application | Calls from | Your installation needs |
|---|---|---|
| Claude Code on your computer, and other applications that run there | Your computer | An address your computer reaches, also an internal one. `https` with a certificate your computer trusts |
| Custom connectors of claude.ai, Claude Desktop, Cowork and the Claude mobile apps | Anthropic's cloud, not your device | An address reachable from the internet, or at least from the addresses Anthropic publishes, on port 443. An address with another port does not connect |

- **Only an internal address?** Use Claude Code. The custom connectors cannot reach it, even when your own browser can. On
  Anthropic's Enterprise plan, an MCP tunnel is another way. It lets the provider reach this address, so your organization
  decides about it first.
- **Your own certificate authority?** Claude Code trusts the certificate store of your operating system. If the certificate is
  not there, name its file before you start Claude Code: `export NODE_EXTRA_CA_CERTS=/path/to/ca.pem`. Never turn
  certificate checking off.
  The tab **Connect** has this as its first step, with the download and the SHA-256 to compare with your administrator.
- **You opened the page at another address?** The commands hold the public address of the installation. Use that one.
- **An address without https?** Signing in is off, and the tab says so. Only a job with a key works then. Put https in front of the installation
  and change its public address. Do not switch off the protection of the AI application: it does not help.
- **An application that is refused** and is not one of the three below needs a client id: see "The sign-in is refused" in its
  steps.
- **A cloud session of Claude Code** does not run on your computer. Do not expect it to reach an internal address.
- **The server has no way to the internet?** The server then uses a copy of the page on which the publisher
  describes the application, and the sign-in page says so. The release has copies for Claude Code, Claude and Visual Studio
  Code. We tried it to the end with Claude Code 2.1.358. For Visual Studio Code we only saw that the server accepts its
  identity. Where the network drops the traffic without an answer, the first sign-in takes about 2 seconds longer.

What the applications do was read on 29 December 2026 in Anthropic's
[network requirements for custom connectors](https://support.claude.com/en/articles/11175166) and
[network configuration of Claude Code](https://code.claude.com/docs/en/network-config). We have not tried every case.

## Connect several organizations

Each organization has its own address and its own connection. Your rights, the organization's rules and what the
application may read apply separately to each.

1. Open **Connect an app** and choose your application.
2. Under **Organization**, choose the organization.
3. Do the steps shown. The page that opens must say the same organization.
4. Choose the next organization and repeat. Earlier connections stay.

An organization that needs its own sign-in or two-factor says so on the page that asks you to allow the application.

In Claude, name each connector after its organization, for example "OpenCTEM Nova Shop". Claude's Free plan allows one
custom connector, so it can hold one organization.

In Claude Code, for two organizations everywhere:

```
claude mcp add-json --scope user openctem-nova-shop '{"type":"http","url":"<address of Nova Shop>","oauth":{"scopes":"mcp:read mcp:write"}}'
claude mcp login openctem-nova-shop
claude mcp add-json --scope user openctem-nova-pay '{"type":"http","url":"<address of Nova Pay>","oauth":{"scopes":"mcp:read mcp:write"}}'
claude mcp login openctem-nova-pay
```

For one organization per project folder, run the command inside each folder with `--scope local` instead of
`--scope user`.

In Codex:

```
codex mcp add openctem-nova-pay --url <address of Nova Pay>
codex mcp login openctem-nova-pay --scopes mcp:read,mcp:write
```

### Using them together

You can ask one question about both. The application asks each organization in turn, and every answer names its
organization. The application itself then holds text from both and could carry it from one to the other. Turn off the
connections you do not need, or use a separate folder or chat for each organization.

### Questions

| Question | Answer |
|---|---|
| Which organization is this connection for? | Ask the application to call `about_connection`. |
| I connected the wrong one | Open **My connected AI apps**, disconnect it, then connect again from the right address. |
| My old connection uses the address without an organization | It keeps working for the organization you chose then. |
| The organization was renamed | The address stays the same. The name you typed in the application does not change by itself. |
| I left an organization | Its connection stops at once. The others keep working. |
| An agent on a server signs in once for many people | Everybody then acts with that one person's rights. Let each person connect, or use an API key with few rights, one for each organization. |
| "You cannot open the organization of this address" | The address is wrong or you are not a member. Copy it again from **Connect an app**. |

## Your own AI agent

These steps follow what the server does. They have not been tried with a particular AI agent yet.

1. **Register it.** An owner or administrator opens the tab **Applications** and selects **Register**. Everyone else gets a message to
   send them. Choose where the sign-in returns to:
   - *It runs on a computer*: `http://127.0.0.1:33418/callback` and `http://localhost:33418/callback` are filled in. Any port
     works later. The host and the part after the port must be exactly what the AI agent uses, so keep both lines.
   - *It has an https address*: the exact address, for example `https://assistant.example.com/callback`. An IP address works too.

   `http` on any other host is refused: others on the network could read the sign-in code. Registered addresses cannot be
   changed; register again instead. The dialog then shows the client id (`octc_...`). It is not a secret.
2. **Fill in its settings:** the address, the client id, a return address, transport "streamable HTTP".
3. **Know what it reads.** The connection reads what you may read in the console. There is nothing to choose. If that is
   everything in the organization, **Allow** asks you to confirm it is you first. At 0 assets, join a team that has assets.
   A connection made before this rule keeps reading only the data given to you directly. To change that, open
   **Settings, You, AI apps** and press **Read everything I may read** (it asks you to confirm it is you). Only you can do
   this for your connections. An owner or administrator who wants to stop an application ends its connection or changes
   the organization's AI policy.
4. **Sign in.** Start the AI agent and open the link it prints. If it runs on another machine than your browser, bring the sign-in back:

   | Way | How |
   |---|---|
   | Over SSH | On the machine with the browser: `ssh -N -L 33418:127.0.0.1:33418 you@your-server`, with the port of the return address, then open the link |
   | Paste the address | After **Allow** the page does not load. Copy its whole address into the AI agent within 1 minute. Never send it to anyone |
   | An https address | Register the AI agent with its https address |
   | Enter a code | The AI agent prints 8 letters, good for 10 minutes. Your organization may have turned this off |
5. **Check** with **Test connection**.
6. **Add the skills.** Get them with git and give your framework the folder `openctem-skills/skills`:

   ```sh
   git clone https://github.com/openctemio/skills openctem-skills
   ```

   Without internet access, download the file under **Add the skills** instead.

## A job without a person

1. **Make a key** under this answer. The dialog says how many assets the key will see. The key of a service account
   works only while the person responsible for the account, who created it, may use AI. When they have left, somebody who may use
   AI makes a new service account and key. The key also stops when the person who made the key leaves or may no longer manage
   service accounts; make a new key then.
2. **Keep the key in the secret store** of the job, as `OPENCTEM_KEY`. Never write it into source code or a prompt.
3. **Try it:**

   ```sh
   curl -sS https://openctem.example.com/api/v1/mcp \
     -H "Authorization: Bearer $OPENCTEM_KEY" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```
4. **Fill in the settings of the AI:** the address and the header `Authorization: Bearer $OPENCTEM_KEY`.

A key never gets the details of a finding, so no address, recorded request or line of code from the platform. A job that
checks a code finding reads the code from its own checkout.

An organization can turn off API keys for MCP under **Policy**. The page then says so instead of showing steps.

## Changing many findings

Ask your AI to confirm findings, start work on them or assign them, and it can do up to 200 in one call, each with its own
reason. It can assign a finding to you, to nobody, or to the owner of its asset; you choose anyone else on the finding's page. This
needs your right to change many findings at once. Where you chose to be asked, or your organization asks for many at once,
nothing changes until you tick and confirm them on one page. Where your organization forbids many at once, the
application says so: it sends one finding at a time where that runs at once, and stops at the first link where you are asked.
The answer names every finding that was left as it was, with why. See [AI acts](../specs/ai-acts.md), R8e.

**A very long list.** By default an application may change 50,000 findings a day for you, and report 1,000 an hour as fixed or ask
for their re-check. An administrator can change these limits, or remove them, in Settings, "When AI has to ask",
"Change limits". Changes you confirm yourself on our page are not counted. Keep in mind:

- Ask it to send findings in calls of 200. A connection has 3,600 requests an hour.
- A list is read by page, up to the first 10,000 matches. Where it filters by the status it changes (for example "new"),
  it reads page 1 again until the list is empty; do not go to page 2.
- Reading descriptions, locations or evidence is limited to 3,600 findings an hour. A list without them is not.
- Over a limit nothing of the call is changed. The answer is `rate_limited` with how many are left and `retry_after_seconds`: the
  application sends fewer, or waits and goes on. You get a notice. Over the request budget the answer is HTTP 429 with
  `retry_after_seconds` in `details`.

Before an application may call a finding a false positive it reads the finding's evidence on the same
connection (`get_finding` with `include` `evidence`). Without that it gets `evidence_first`, which names the call
to make. Whoever decides the request sees whether the evidence was read.

## Checking a fix again

Ask your AI to check up to 50 findings again. The platform runs the check that found each one, on the same target, as
"Retest now" does; you need the right to verify findings. The answer says for each finding whether a check started, and why not.
The result comes later. A clean check can close a finding as fixed without another question, where your organization lets checks
do that. See [AI acts](../specs/ai-acts.md), R8j.

## Remediation tasks

Ask your AI to turn findings into tasks ("group the open critical findings and give each team its fixes"). It reads the fix
groups, which say how many findings are already in a task, have their own issue or are not confirmed, and who owns the assets.
Then it creates or changes up to 20 tasks in one call, each with a title or a fix group, findings, an assignee or a team, and a
due date. It needs your right to manage remediation tasks, and it sees only the findings you see.

- A finding is in one task. One that is already in a task, has its own issue, is closed or belongs to a pentest campaign is
  left out, and the answer names it.
- Ask it to preview first to see the result without saving anything.
- Nothing is sent to your tracker.
- A task is not given to a person who could not open all of its findings; nobody gains access this way.
- Where you chose to be asked, one confirmation covers the whole call.

## Without the skills installed

The application asks the server for the guide of a job with the tool `get_guide`, and one answer holds what it needs:
the instructions and the files the job reads. For checking findings that includes the advice for every kind of
finding; an application that already knows the kinds can name up to 4 of them (for example web or package) and get
only theirs. A file that is needed only now and then is asked for by its name.

## It does not connect

| You see | What to do |
|---|---|
| You pressed **Allow**, but the application still waits, or the browser cannot open a page at `http://localhost` | The application runs on another machine than your browser. See [The application runs on another machine](#the-application-runs-on-another-machine) |
| A custom connector of Claude does not reach the address, but your browser does | It calls from the internet, on port 443 only. See [Does it need a public address?](#does-it-need-a-public-address) |
| 404, "There is no MCP server here", or 403, "Cross-origin request refused" | The address is wrong. Use `/api/v1/mcp`, not `/mcp` |
| The page "Cannot connect the application" | The server cannot read the page on which the publisher describes the application: an administrator registers the application under **Applications**. Or the client id is wrong, or the return address is not the registered one. `127.0.0.1` and `localhost` are two addresses |
| `invalid_grant` | The sign-in code works for 1 minute, once. Sign in again |
| "This request is no longer available." | The page was open for more than 10 minutes. Sign in again |
| 401, "Invalid credentials" | The connection ended, or the key is wrong or expired |
| It connects but sees 0 assets | The person may read no asset in the console, or the connection is older and reads only their own data: see step 3 |
| Tools are missing | A tool shows only when you may use it, you allowed it and your organization has it on. Was the connection allowed for reading only? See [How much it may do](#how-much-it-may-do) |

See also [MCP authorization](../architecture/mcp-authorization.md).
