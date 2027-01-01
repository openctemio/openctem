# Reading the repository

Code and leaked secrets are judged in the repository. While you check findings you only read: no commit, no push, no change in the repository. A sign-in made for reading is not a yes to anything else.

## Where it is

- Look only in the folder the person works in, or names. Never search the disk for it.
- Never open a credential file (`.git-credentials`, `.netrc`, `.ssh`) or a keychain, never run `git credential fill`, and never read environment variables, to find a sign-in. Do not search the disk for them, also not with the values hidden. Git uses the sign-in by itself, or there is none.
- Check that it is the right repository before you use it.
- Read the commit of the finding with `git cat-file blob <commit>:<path>`. It checks nothing out.

## Ask Git, without a prompt

`GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never GIT_ASKPASS= git ls-remote <address> HEAD`

`GIT_ASKPASS=` stays empty, so that no empty password is sent to the server. `LC_ALL=C` keeps the messages in English. For an SSH address, also set GIT_SSH_COMMAND to `ssh -o BatchMode=yes`.

The address in a finding came from a scan report. Run this only for a host the person named or already uses in this work, with an https or SSH address. An address, commit or path with anything but letters, digits and `. _ - / : @` is not put into a command.

## A repository that is not on the machine, or a commit that is missing

When may you fetch?

- The finding has `code_access.fetch`: your organization confirmed that repository. Use its address and commit.
- It has none, as with a server that does not send it yet: only when the person named the repository or confirmed it. The name in a finding is not enough.
- In both cases, only after the person said yes for that host, once in this conversation.

At the start of a run, collect the repositories and commits of all findings that need code, settle the sign-in for each host, and fetch them all. Reading then needs no network, so a sign-in that is forgotten later does no harm.

For each repository and commit, in a new temporary folder that only you can open, outside their work:

1. `git init --bare <folder>`
2. `git -c core.hooksPath=/dev/null -c protocol.allow=never -c protocol.https.allow=always -c http.followRedirects=false -c fetch.fsckObjects=true --git-dir=<folder> fetch --depth=1 --no-tags --no-recurse-submodules <address> <commit>`
3. Read with `git --git-dir=<folder> cat-file blob <commit>:<path>`, and search with `git --git-dir=<folder> grep <word> <commit>`.

For an SSH address that the person gave, put `protocol.ssh.allow=always` in place of the https one. A server that refuses a fetch by commit: fetch the branch of the finding without `--depth=1`, and use it only when the commit is in it. No checkout, worktree, submodule or LFS, and nothing from the repository is run. Delete the folder at the end.

## When Git refuses

`could not read Username` or `Permission denied` means there is no sign-in. `Authentication failed`: it is wrong or expired. `not found`: no right to it, or a wrong address. `Could not resolve host` or a timeout is the network, not the sign-in.

Say it once for each host, in plain words, with the steps below. Then go on with the findings that do not need the repository, and try again at the end.

The person does this in their own terminal, never in this conversation. A token or password is never pasted here, and never put into the address.

| Host | Sign in with the browser |
|---|---|
| GitHub | `gh auth login`, then `gh auth setup-git` |
| GitLab, also their own | `glab auth login --hostname <host> --web --setup-git-credential-helper`, on a server without a browser `--device` instead of `--web` |
| Azure DevOps, Bitbucket | Git Credential Manager: run `git ls-remote <address>` and sign in in the window |

`unknown flag: --web` means that glab is too old: 1.125 or later is needed, and the package of a Linux system can be older. The page below says where to get it.

A browser sign-in usually gives their full rights, writing included, until they sign out. On a shared machine or a server, or for a long run, a read-only token that ends soon is better.

All steps, and how to end the access afterwards: https://docs.openctem.io/user-guide/let-your-ai-app-read-code/

An application that cannot run Git uses its own connector for the Git provider, when the organization allows it, or works from the lines OpenCTEM sends.
