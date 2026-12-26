# Skills for connected AI applications

- Status: Building
- Design: [MCP server](../architecture/mcp-server.md)

## Problem

A person connects their own AI application to the MCP server. It sees the tools, but not how to use them together: it
lists closed findings as open work, adds up totals that overlap, or reads an empty list as "we are safe". Solved when the
application can read one short instruction per job, written by us, that always matches the installed server.

A *skill* is a folder with a `SKILL.md` file in the open [Agent Skills](https://agentskills.io/specification) format. It
is text only. The skill is never the guard: rights, organization, masking and limits are enforced by the server for every
call, also when an application ignores the skill.

## Requirements

**The skills**

- **R1.** Each skill is written once, in the top-level `skills/` folder, as text without scripts, secrets or links that leave the folder.
- **R2.** Each skill keeps the strictest common subset of what the known clients accept (list below).
- **R3.** Every tool, argument, fixed value and result field a skill names exists in the MCP server of the same commit.
- **R4.** `openctem-my-work-today` lists what one person should work on now. It reads only.
- **R5.** `openctem-check-cve` says where a CVE was found. It never says "not affected" from an empty list, and it names what was not checked. It reads only.
- **R6.** `skills/` can be copied elsewhere and still work: its own README and LICENSE, one manifest with name, version and checksums, and plugin files. A script makes the manifest and the plugin files; a stale one fails CI.
- **R7.** `skills/` is under Apache-2.0. The rest of the repository keeps its licence. Both are written where people look for the licence.
- **R8.** A pull request that changes only `skills/` still runs the tests that read it, and counts as security-sensitive.
- **R9.** `skills/README.md` says per application how to install, update and remove the skills and how to add the MCP server with sign-in. A command stands there only when the application's documentation or its own program confirms it; otherwise the way is to copy the folders. The README says which applications were tried. No key or token stands in a command, and nothing is piped from the internet into a shell.
- **R10.** An application nobody has heard of can use the skills through open standards alone: the skill format, a shared folder, the MCP address with sign-in. Nothing in a skill is for one application; what one application needs stands in the generated plugin files.

The subset of R2:

- The folder name equals `name`: `a-z`, `0-9` and single hyphens, at most 64 characters, starting with `openctem-`.
- Only `name`, `description`, `license`, `compatibility` and `metadata` (text values). No `allowed-tools`: a skill hands out no permission.
- The description has at most 1,024 characters, its first sentence at most 200, and no `<` or `>`.
- `SKILL.md` has fewer than 500 lines and about 5,000 tokens at most.
- Only `SKILL.md` and `references/*.md`, linked with relative paths one level deep.
- Plain ASCII, no client placeholders (`$1`, `${X}`, `{{x}}`), no commands to run.

## Acceptance scenarios

1. **A renamed tool** (R3): given a skill that calls `list_findings`, when the tool or one of its arguments gets another name, then the test names the skill and the word.
2. **A wrong value** (R3): given a call with `sla_status` set to a value the list refuses, then the test fails.
3. **A tool that is none** (R3): given a word in backticks that looks like a tool, an argument or a result field and is none, then the test fails.
4. **A format mistake** (R2): given one deliberate mistake for each rule of the subset, then each is reported.
5. **Nothing found** (R5): given no finding of a CVE, then the skill tells the application to say that nothing was found that this connection can see, and what was never checked.
6. **A changed skill** (R6): given a changed file without a new manifest, then CI fails and names the command.
7. **A copy** (R6): given only the `skills/` folder, then every relative link still points to a file.

8. **An unknown application** (R10): given an application that reads the open format and is not in the list, then the README has steps that name no product.

## Permissions and isolation

- Who may do it: nothing new. A skill holds no credential and grants no tool.
- Data scope and other organizations: a skill is the same for everybody and holds no data. One connection belongs to one organization; the skills say never to merge two.
- What could be abused: a changed skill could tell an application to do harm. So the folder is reviewed as security-sensitive, it has no scripts, and the manifest carries checksums. Text of findings that gives orders stays marked as data by the server, and the skills repeat the rule.
- Audit: the calls are audited as before.

## Data

- Migration: none.

## Out of scope

- Skills that propose or write, reports and triage: later, each with its own proof.
- Proof with real models that a skill improves answers. Until then nothing says that a skill is proven.
- Publishing a copy to another repository.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `internal/infra/http/handler`: `TestSkillsKeepTheCommonSubset`, `TestSkillFormatCheck_FindsEachMistake` |
| R3 | `internal/infra/http/handler`: `TestSkillsMatchTools`, `TestSkillsReadFieldsThatExist`, `TestSkillToolCheck_FindsEachMistake` |
| R4, R5 | `internal/infra/http/handler`: `TestSkillsMatchTools`, `TestCheckCVESkill_NeverSaysNotAffected` |
| R6 | `internal/infra/http/handler`: `TestSkillsPackage`; `scripts/skills_manifest_test.py` |
| R7 | `internal/infra/http/handler`: `TestSkillsPackage` |
| R8 | `.github/scripts/changed.test.sh`, `.github/scripts/go-affected.test.sh` |
| R9, R10 | `internal/infra/http/handler`: `TestSkillsPackage` (every application has install, update and remove; no key in a command). The commands were run by hand with the programs named in the README |
