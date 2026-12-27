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

- **R1.** Each skill is written once, in `internal/app/skillpack/files/` of the server, as text without scripts, secrets or links that leave the folder.
- **R2.** Each skill keeps the strictest common subset of what the known clients accept (list below).
- **R3.** Every tool, argument, fixed value and result field a skill names exists in the MCP server of the same commit.
- **R4.** `openctem-my-work-today` lists what one person should work on now. It reads only.
- **R5.** `openctem-check-cve` says where a CVE was found. It never says "not affected" from an empty list, and it names what was not checked. It reads only.
- **R6.** That folder can be copied elsewhere and still work: its own README and LICENSE, one manifest with name, version and checksums, and plugin files. A script makes the manifest and the plugin files; a stale one fails CI.
- **R7.** The folder is under Apache-2.0, so that anyone may copy it into their application. Its LICENSE goes with every copy and every download. The rest of the repository keeps its licence.
- **R8.** A pull request that changes only a skill still runs the tests that read it, and counts as security-sensitive.
- **R9.** The README of the folder says per application how to install, update and remove the skills and how to add the MCP server with sign-in. A command stands there only when the application's documentation or its own program confirms it; otherwise the way is to copy the folders. The README says which applications were tried. No key or token stands in a command, and nothing is piped from the internet into a shell.
- **R10.** An application nobody has heard of can use the skills through open standards alone: the skill format, a shared folder, the MCP address with sign-in. Nothing in a skill is for one application; what one application needs stands in the generated plugin files.

**Without installing, and installing without internet**

- **R11.** The tool `get_guide` returns a whole skill by its fixed name, and the list of names without one. It needs no permission, holds no data of an organization, and takes no path.
- **R12.** Only text compiled into the server passes the result guard uncut. Every other result is cut and cleaned as before.
- **R13.** The skills are also MCP prompts of the same names. The first 512 characters of the server's instructions name `get_guide`.
- **R14.** A signed-in member downloads the package, or one skill, as a zip file from the console. The server holds the files, so no internet access is needed.
- **R15.** The console page asks which application the person uses and shows only its steps, with the address of this installation and copy buttons. Its commands are those of that README. It says which steps we have not tried.
- **R16.** The tool `about_connection` says which organization and person a connection works for, how it signed in and the server version. No e-mail address, no ids, nothing of another organization. The names are marked as data. Fields beside the names say what the connection sees: `data_scope` (`all_organization` or `own_groups`, by the rule the reads follow), `visible_assets` (only with the right to read assets, counted as the caller) and, for an application, `sign_in_flow` (`browser` or `device`). A field that could not be found out is left out.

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
7. **A copy** (R6): given only the folder, then every relative link still points to a file.
8. **An unknown application** (R10): given an application that reads the open format and is not in the list, then the README has steps that name no product.
9. **A whole guide** (R11): given an application without the skill, when it calls `get_guide` with the name, then it gets the full text; with `../LICENSE` it gets `invalid_argument`.
10. **The guard stays** (R12): given another tool result with a long field `guide` that holds a password, then the text is cut and the password removed.
11. **Two organizations** (R16): given a connection to one organization, when it calls `about_connection`, also with the id of another one, then it never learns the name of the other.
12. **A failed read** (R16): given the database is away, then the application learns only that it failed.
13. **No assets in sight** (R16): given a connection whose person belongs to no group that owns assets, when it calls `about_connection`, then `data_scope` is `own_groups` and `visible_assets` is 0; without the right to read assets, or when the count fails, there is no number and no error.
14. **Another application** (R15): given a person who picks another application, then the steps of the first are gone and every command holds the address of this installation and no key.

## Permissions and isolation

- Who may do it: a skill holds no credential and grants no tool. `get_guide` and `about_connection` need no permission; any member may download the skills, API keys may not.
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
| R11, R13, R16 | `internal/infra/http/handler`: `TestGetGuide_ReturnsTheWholeSkill`, `TestGetGuide_NamesAreFixed`, `TestGuidePrompts_AreTheSkills`, `TestInstructions_NameTheGuideFirst`, `TestAboutConnection_SaysWhoAndWhere`, `TestAboutConnection_NamesAreDataAndErrorsAreQuiet`, `TestAboutConnection_SaysWhatItSees`, `TestAboutConnection_NeverHintsAtHiddenAssets`; `internal/app/mcpoauth`: `TestDeviceFlowEndToEnd`, `TestFullDataGrantLifecycle` |
| R12 | `internal/infra/http/handler`: `TestGetGuide_TheGuardStaysForEverythingElse` |
| R14 | `internal/infra/http/handler`: `TestSkillsDownload`; `internal/app/skillpack` |
| R15 | `web/src/features/mcp-oauth/__tests__/client-setup.test.tsx` |
