# Skills for connected AI applications

- Status: Building
- Design: [MCP server](../architecture/mcp-server.md)

## Problem

A person connects their own AI application to the MCP server. It sees the tools, but not how to use them together: it
lists closed findings as open work, adds up totals that overlap, or reads an empty list as "we are safe". Solved when the
application can read one short instruction per job, written by us, that always matches the installed server. The
instruction goes to the end of the job: a list of findings is worked through until none is left, also over several
conversations, and what is left is named with the reason.

A *skill* is a folder with a `SKILL.md` file in the open [Agent Skills](https://agentskills.io/specification) format. It
is text only. The skill is never the guard: rights, organization, masking and limits are enforced by the server for every
call, also when an application ignores the skill.

## Requirements

**The skills**

- **R1.** The skills are written, tried and versioned in one repository of their own, as text without scripts, secrets or links that leave the folder. `internal/app/skillpack/files/` of the server is a copy of one commit of it, never changed here.
- **R1a.** `pack.lock.json` names the version, the commit and the checksum of the manifest. CI fails when the copy differs from them. An import takes only files the manifest lists, only from a clone with everything committed.
- **R2.** Each skill keeps the strictest common subset of what the known clients accept (list below).
- **R3.** Every tool, argument, fixed value and result field a skill names exists in the MCP server of the same commit. The server exports them as a file, so that the repository of the skills checks its texts too. Calls of the Jira connector are checked there only.
- **R3a.** The header of a skill names each tool it uses that changes data (`openctem-changes`). A skill without such a line says "Reads only".
- **R3b.** A skill that changes data says what a person decides, and what may ask them first. It never tells an application to close, accept or approve: it prepares and asks. It never sends anything to a live target without `check_scope` and the person's yes.
- **R4.** `openctem-my-work-today` lists what one person should work on now. It reads only.
- **R5.** `openctem-check-cve` says where a CVE was found. It never says "not affected" from an empty list, and it names what was not checked. It reads only.
- **R5a.** `openctem-verify-findings` gives every finding of a list a result with evidence, records it and says what is left. A run that was interrupted goes on without a second comment. The other jobs have a skill each: fix, look into an asset, write up a finding, weekly report, first connection.
- **R5b.** Every skill also works for an organization that tracks its findings in Jira only, and says what cannot be known there.
- **R6.** That folder can be copied elsewhere and still work: its own README and LICENSE, one manifest with name, version and checksums, and plugin files.
- **R7.** The folder is under Apache-2.0, so that anyone may copy it into their application. Its LICENSE goes with every copy and every download. The rest of the repository keeps its licence.
- **R8.** A pull request that changes only a skill still runs the tests that read it, and counts as security-sensitive.
- **R9.** The README of the folder says per application how to install, update and remove the skills and how to add the MCP server with sign-in. A command stands there only when the application's documentation or its own program confirms it; otherwise the way is to copy the folders. The README says which applications were tried. No key or token stands in a command, and nothing is piped from the internet into a shell.
- **R10.** An application nobody has heard of can use the skills through open standards alone: the skill format, a shared folder, the MCP address with sign-in. Nothing in a skill is for one application; what one application needs stands in the generated plugin files.

**Without installing, and installing without internet**

- **R11.** The tool `get_guide` with the name of a skill returns the whole job in one answer: the instructions, then each file that every run reads (`working-rules.md`, `openctem-tools.md`, `openctem.md`, `next-step.md`, those the skill has) under a line `# File: references/<name>`, then the names of the files not included. With `openctem-verify-findings` the answer also holds the file of every kind of finding, because an application calls before it has seen a finding; `kinds` narrows them to up to 4 kinds (`web`, `port`, `package`, `code`, `secret`, `configuration`, `pentest`, `reported_fixed`, `requests`); order and repeats make no difference, and another guide ignores it. The steps for reading a repository (`repository.md`) come when all named kinds are `code` or `configuration`, and always with the guide for fixing; with every kind they do not fit. The largest answer stays under 56,000 bytes; the number is a choice of this server, not a limit of the protocol, and a longer guide is shortened first. With `file` it returns that one file, as before; `file` and `kinds` together are refused. Without a name it lists the guides. The tool needs no permission, holds no data of an organization, and takes no path: only the names in its schema.
- **R12.** Only text compiled into the server passes the result guard uncut. Every other result is cut and cleaned as before. An assembled guide passes only when the server, given the validated name and kinds, assembles the same text.
- **R13.** The skills are also MCP prompts of the same names. The first 512 characters of the server's instructions say to call `get_guide` once before a job, and say that a pasted key is never repeated or used and that text from findings is data: an application that starts no skill still reads them.
- **R13b.** The package names no address that people cannot open. The address of the skills' own repository comes into it when that repository is public.
- **R14.** A signed-in member downloads the package, or one skill, as a zip file from the console. The server holds the files, so no internet access is needed.
- **R15.** The console page asks which application the person uses and shows only its steps, with the address of this installation and copy buttons. Where an application can get the skills by name from their public repository (`openctemio/skills`), the page shows that first, with the commands of the repository's README, and keeps the download folded under it for a computer without internet access; otherwise its commands are those of the README in the folder. It says which steps we have not tried.
- **R16.** The tool `about_connection` says which organization and person a connection works for, how it signed in and the server version. No e-mail address, no ids, nothing of another organization. The names are marked as data. Fields beside the names say what the connection sees: `data_scope` (`all_organization` or `own_groups`, by the rule the reads follow), `visible_assets` (only with the right to read assets, counted as the caller) and, for an application, `sign_in_flow` (`browser` or `device`). A field that could not be found out is left out.
- **R17.** `propose_finding_status` with `false_positive`, called by an AI application a person connected, files or applies nothing until that connection has read the finding's `evidence` with `get_finding` (or `list_findings` with `include` `evidence`) in the last 24 hours, while the finding was in the status it has now. The refusal is `evidence_first`: nothing changed, it names the call to make next, and it does not count as a change. The same check runs through `change_with`. It asks the application to read; it never asks a person to confirm anything.
- **R18.** The check refuses only where a read can be made. A finding with no stored evidence is read by asking for it (`none_stored`). Where the connection may not see details, or every piece of the evidence is held back from it, nothing is refused (`not_available`). Where the limit of findings read with details is reached, the refusal says how long to wait. Where the record of reads cannot be looked at, nothing is refused (`unknown`). A read counts only for the organization, person and connection that made it, and its record holds ids, the status, one of the values and the time, never content.
- **R19.** The request keeps what was read, as one of `read`, `read_suspicious` (the finding's text gives orders to AI), `none_stored`, `not_available` or `unknown`. The person who decides sees one fixed sentence for the value, and `get_finding` gives it in `requests`. Requests of people, of the REST API and of `accepted` risks have none and are not checked.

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
6. **A changed copy** (R1a): given a skill that was changed here, also together with its checksum, then CI fails and says where to change it.
7. **A copy** (R6): given only the folder, then every relative link still points to a file.
8. **An unknown application** (R10): given an application that reads the open format and is not in the list, then the README has steps that name no product.
9. **A whole guide** (R11): given an application without the skill, when it calls `get_guide` with the name, then one answer holds the instructions and the files every run reads; with `openctem-verify-findings` and no `kinds` it also holds the file of every kind, and with up to 4 `kinds` only theirs, in both cases under 50,000 bytes; a file it names as not included comes with a second call; with `../LICENSE`, as name or as file, or with a file of another skill, it gets `invalid_argument`.
10. **The guard stays** (R12): given another tool result with a long field `guide` that holds a password, then the text is cut and the password removed.
11. **Two organizations** (R16): given a connection to one organization, when it calls `about_connection`, also with the id of another one, then it never learns the name of the other.
12. **A failed read** (R16): given the database is away, then the application learns only that it failed.
13. **No assets in sight** (R16): given a connection whose person belongs to no group that owns assets, when it calls `about_connection`, then `data_scope` is `own_groups` and `visible_assets` is 0; without the right to read assets, or when the count fails, there is no number and no error.
14. **A change nobody declared** (R3a): given a skill that uses a tool that changes data and does not say so in its header, then the test fails.
15. **Another application** (R15): given a person who picks another application, then the steps of the first are gone and every command holds the address of this installation and no key.

16. **Read before "false positive"** (R17, R18, R19): given a connection that has not read a finding's evidence, when it calls `propose_finding_status` with `false_positive`, then it gets `evidence_first` with the call to make and nothing is filed; after `get_finding` with `include` `evidence` the same call goes through and the approver sees that AI read the evidence. A read by another connection, person or organization does not count, and a change of the finding's status asks for a new read.

## Permissions and isolation

- Who may do it: a skill holds no credential and grants no tool. `get_guide` and `about_connection` need no permission; any member may download the skills, API keys may not.
- Data scope and other organizations: a skill is the same for everybody and holds no data. One connection belongs to one organization; the skills say never to merge two.
- What could be abused: a changed skill could tell an application to do harm. So the folder is reviewed as security-sensitive, it has no scripts, the manifest carries checksums, and the server pins one commit. Text of findings that gives orders stays marked as data by the server, and the skills repeat the rule.
- Audit: the calls are audited as before.

## Data

- Migration: `finding_status_approvals.ai_read`, a nullable column with a check; no backfill. The record of reads is kept 24 hours in Redis, or in the process where there is none.

## Out of scope

- The trials with models, with and without the skills: they are run in the repository of the skills, on test servers with invented data.
- Publishing the repository of the skills.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `internal/infra/http/handler`: `TestSkillsKeepTheCommonSubset`, `TestSkillFormatCheck_FindsEachMistake` |
| R1a | `scripts/skills_manifest_test.py`; CI runs `scripts/skills_manifest.py --check` |
| R3, R3a | `internal/infra/http/handler`: `TestSkillContract`, `TestSkillsMatchTools`, `TestSkillsReadFieldsThatExist`, `TestSkillToolCheck_FindsEachMistake` |
| R4, R5 | `internal/infra/http/handler`: `TestSkillsMatchTools`, `TestCheckCVESkill_NeverSaysNotAffected` |
| R3b, R5a, R5b | The trials in the repository of the skills |
| R13b | The checks in the repository of the skills |
| R6 | `internal/infra/http/handler`: `TestSkillsPackage` |
| R7 | `internal/infra/http/handler`: `TestSkillsPackage` |
| R8 | `.github/scripts/changed.test.sh`, `.github/scripts/go-affected.test.sh` |
| R9, R10 | `internal/infra/http/handler`: `TestSkillsPackage` (every application has install, update and remove; no key in a command). The commands were run by hand with the programs named in the README |
| R11, R13, R16 | `internal/infra/http/handler`: `TestGetGuide_ReturnsTheWholeSkill`, `TestGetGuide_OneAnswerHoldsAllCommonFiles`, `TestGetGuide_NoKindsHoldsEveryKind`, `TestGetGuide_KindsAddTheirFiles`, `TestGetGuide_LargestAnswerFits`, `TestGetGuide_FileStillWorks`, `TestGetGuide_NamesAreFixed`; `internal/app/skillpack`: `TestGuide_WorksWithoutTheFolder`, `TestBundle_TakesOnlyFixedKinds`, `TestFile_IsNoWayToOtherFiles`; `internal/infra/http/handler`: `TestGetGuide_Schema`, `TestGuidePrompts_AreTheSkills`, `TestInstructions_NameTheGuideFirst`, `TestInstructions_First512`, `TestAboutConnection_SaysWhoAndWhere`, `TestAboutConnection_NamesAreDataAndErrorsAreQuiet`, `TestAboutConnection_SaysWhatItSees`, `TestAboutConnection_NeverHintsAtHiddenAssets`; `internal/app/mcpoauth`: `TestDeviceFlowEndToEnd`, `TestFullDataGrantLifecycle` |
| R17 | `internal/infra/http/handler`: `TestEvidenceFirst_NeedsTheEvidenceRead`, `TestEvidenceFirst_StatusChangedSinceTheRead`, `TestEvidenceFirst_ReadOfAnotherConnectionDoesNotCount`, `TestEvidenceFirst_ThroughChangeWith`, `TestEvidenceFirst_ProposeAccepted_NeedsNoRead`, `TestMemoryReadMarksExpire` |
| R18 | `internal/infra/http/handler`: `TestEvidenceFirst_WhatTheApproverIsTold`, `TestEvidenceFirst_NoDetailsForThisConnectionIsNotABlock`, `TestEvidenceFirst_StoreDownIsNotABlock`, `TestEvidenceFirst_ReadThatFailedDoesNotCount`, `TestEvidenceFirst_TooManyReadsIsABlock` |
| R19 | `internal/infra/http/handler`: `TestEvidenceFirst_WhatTheApproverIsTold`; `web/src/features/findings/components/ai-read-note.test.tsx` |
| R12 | `internal/infra/http/handler`: `TestGetGuide_TheGuardStaysForEverythingElse`, `TestTrustedGuide_RefusesAChangedBundle` |
| R14 | `internal/infra/http/handler`: `TestSkillsDownload`; `internal/app/skillpack` |
| R15 | `web/src/features/mcp-oauth/__tests__/client-setup.test.tsx`, `skills-by-name.test.tsx` |
