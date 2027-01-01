# Knowledge workspace: writing documents for AI

- Status: Building
- Design: [ai-knowledge.md](../architecture/ai-knowledge.md), [RFC-139](../rfcs/RFC-139-ai-knowledge-and-skills.md)

## Problem

People who know how an organization works write its AI knowledge in a form: a title, a small box, and the text goes
straight to approval. There is no draft, no way to read back what was written, no comparison and no reason beside a
rejected text. We are done when somebody can open the page, start writing at once, leave, come back, and see at any
time what AI reads and what it does not.

A *folder* is a knowledge source and a *file* is a document with all its versions (its lineage).

## Requirements

Server

- **R1.** A file has at most one draft, saved on the server. Several people may work on it in turn. A draft is never
  retrieved: not by a run, not by another person's preview, not by an export.
- **R2.** Only people with `ai:knowledge:manage` see drafts. In a team folder a draft is open only to members of the
  folder's teams, to people who wrote in it, and to the organization owner. Others learn who works on a draft and
  since when, so that they know whom to ask. They do not get its name, size or text, a search gives no sign of it, also
  not by a count, and they cannot replace, send, move or delete it, also not with its folder, and
  not when it was started a moment ago. One exception, on purpose: names in a folder are unique (R8), so a person who
  gives a file the name of a closed draft is told that the name is taken, not which file has it or whose it is. The text
  of a draft is stored encrypted with the server's key.
- **R3.** Saving states the revision it started from. Another revision answers a conflict naming who saved and when.
  Nothing is overwritten.
- **R4.** Sending turns the draft into the next version, which waits for approval. The version in use keeps serving.
  A credential refuses the sending, not the saving; saving names the line.
- **R5.** The exact text of drafts and versions is kept. An older version, stored only as sections, is rebuilt from
  them and says so. Text that is not valid UTF-8 is refused with a clear message, never shortened silently.
- **R6.** Everybody who wrote in a version is its author for the second-person rule, also when the draft began from
  text nobody has approved yet. Whoever moves a file becomes an author too.
- **R7.** A file is approved or rejected on its own, by the version the person looked at. Approving the first file of
  a new folder approves the folder. A folder that is off or rejected stays so. A rejection keeps its reason.
- **R8.** A new name is part of the text AI reads, so it goes through a draft and approval. Files in one folder have
  different names.
- **R9.** Moving a file ends its approval: AI stops reading it until somebody approves it in the new folder.
- **R10.** Any version can be read, compared and restored. Restoring makes a draft; it replaces an open draft only
  when the request names that draft's revision.
- **R11.** Trying a question may include drafts the person wrote in, ranked with the approved text. The draft stands
  in for its file's version in use. No model is called and nothing is stored.
- **R12.** With `ai:knowledge:read` alone a person reads text in use, in folders for everybody or for their teams. A
  restricted folder is read only by the teams it names: one open to everybody stays with `ai:knowledge:manage`. Folders
  that are not approved, texts not in use, and their names and numbers are not told. Members hold this permission.
- **R13.** The answer to "who reads this" is worked out from the same rules as retrieval.
- **R14.** Limits count drafts: 256 KB a file, 50 MB and 2,000 files an organization.
- **R15.** Each change has an audit entry with ids, version and size, never text. Autosaving writes one entry when a
  person starts on a draft, not one for each save.
- **R27.** An approval is given to the exact text a person read. Reading a version returns a digest over its folder,
  name, text and the passages cut from it; approving names that digest. The server compares it with the stored
  rows and approves in one statement, under the folder's lock. Otherwise it answers that the text changed while it
  was read, and names the version to read now. No route changes a version after it was sent.
- **R28.** AI reads a passage only from a version whose digest, computed again in the statement that chooses the
  passages, is the approved one. The file then says that its text is not the approved one. Versions approved before the
  digest was recorded have none and keep serving until their next approval.
- **R30.** Approving a folder lets AI read its approved texts, no more. Texts that wait stay waiting, each until somebody
  approves it by its digest.

Page

- **R16.** `/settings/ai/knowledge`. The old tab and its links lead there. Files are found by name or text, stand in
  their folder with their state in words, and several can be open.
- **R17.** *New file* opens an empty page or a template and nothing else is asked when a folder exists. A folder asks
  two questions: who may read it, and how sensitive the text is.
- **R18.** Write, Split and Preview, with line numbers, Markdown colours and scrolling together. Tab leaves the editor.
  With 256 KB in 5,000 lines, 95 of 100 letters show within 50 ms on a desktop and on a phone slowed four times; Enter
  within 50 ms on a desktop and 100 ms on that phone.
- **R19.** Text is saved without pressing anything. When saving fails, the text stays in this browser until it is
  saved, and is offered again. The copy belongs to one person in one organization. It is removed once saved, at sign-out,
  when the organization changes and after 7 days at most. A text that seems to hold a credential is not copied: the page
  then says that the text is only on this screen.
- **R20.** The page says what is saved, which version is in use, who reads it and how large it is.
- **R21.** Several `.md` and `.txt` files can be added at once; each shows its own result. An existing name becomes a
  draft of that file, never a silent replacement.
- **R22.** Find in the file, an outline of headings, shortcuts in the tooltips, the next file waiting for me.
- **R23.** The folder tree, the editor and the comparison know nothing about knowledge: file kinds, limits, states and
  actions are given to them from outside, so other sets of texts can use them.
- **R25.** The preview loads nothing from another site: a picture in the text shows as its description and address.
- **R26.** This page takes documents only. A `SKILL.md` is not added; the page says that documents are facts an AI looks
  up, not instructions it follows.
- **R29.** The page is made to grow. With no file it is one place to start. Folders fold, with their number of files and
  how many wait; a folder shows 50 files and then *Show more*, a search looks at all of them. The history shows
  the version in use, what waits and the newest 20, then *Show more*. Nothing on the page counts on a small number.
- **R24.** A phone shows the list, then the file at full width. Everything works by keyboard and screen reader.

## Acceptance scenarios

1. **A draft reaches nobody** (R1, R11). Given a file in use and a draft of it, when an AI agent retrieves, or a
   colleague tries a question, then only the text in use is found, also when the colleague names the draft.
2. **My own draft in a question** (R11). When its writer includes the draft, then its passages are marked as draft and
   the file's version in use is left out. A team or restricted folder still limits which AI agent gets them.
3. **Two people save** (R3). Given both opened revision 1 and one saved, when the other saves, then the answer is a
   conflict with the name and time, and the stored text is the first one's.
4. **Sending** (R4). Version 1 serves until version 2 is approved, then only version 2. The draft is gone after sending.
5. **A password** (R4). The draft is saved and names the line; sending is refused; neither log nor audit has the value.
6. **Written by two, sent by one** (R6). With the second-person rule on, neither writer can approve; a third can.
   The same after editing a waiting text of somebody else.
7. **Moving is no way round** (R2, R9). A file moved from a team folder to one for everybody is not retrieved until
   approved there, and with the rule on the mover cannot approve it. A person who may not open its draft cannot move it.
8. **Renaming is no way round** (R8). AI keeps getting the old name until approval. A name that reads like an order
   to a model holds the version back.
9. **Restoring** (R10). An old version comes back as a draft; the version in use does not change. With a draft open
   and no revision named, the answer is a conflict.
10. **Rejected** (R7). The reason stands beside the text; the version in use still serves; other waiting files in the
    folder are untouched. Approving in a folder that is off is refused.
11. **Changed under the approver** (R7). A version sent after the approver opened the file is not approved.
12. **Reader** (R12). Gets text in use of an organization folder; a team folder's text only as a member; a restricted
    folder for everybody answers like one that does not exist, and is absent from lists and search; never a
    draft, a waiting or a rejected text. Every change answers 403.
13. **Another organization** (all). Every route answers 404 for its files, folders, versions and drafts, also as a
    target of a move.
14. **Old version** (R5). A version without full text opens with its sections and headings, marked as rebuilt.
15. **Limits** (R14). 256 KB and one byte is refused on saving.
16. **First file** (R17). With no folder: *New file* asks the two questions once, then the page is ready to write.
17. **Connection gone** (R19). Typing goes on, the page says it is not saved, and after a reload the text is offered.
18. **Upload** (R5, R21, R26). Of five files, two are saved as drafts; one is too large, one is not UTF-8 text and one is
    `SKILL.md`; each of these says so and nothing of it is stored.
19. **Pictures** (R25). A text with `![x](https://example.com/a.png)` is previewed without a request to that host.
20. **Approving one of two** (R7). With two files waiting in a folder, approving one leaves the other waiting, and a
    new version of an approved file is not covered by the old approval.
21. **A colleague's closed draft** (R2). Given a draft in a team folder, when a colleague outside the team opens the
    file or searches for a word of it, then the page names who works on it and the search finds nothing.
22. **A password in a text that is not saved** (R19). With the connection gone, no copy is kept in the browser, and the
    page says so.
23. **Changed while it was read** (R27). The text, the name, the folder or a passage changes after the approver opened the
    version, also under the same version number: approving answers that the text changed, and nothing is approved.
24. **Two approvers at once** (R27). One approval is done and recorded once; the other person is told it was decided.
25. **A row changed in the database** (R28). A changed name, text or passage, an added passage, and a waiting version set to
    approved by hand are not served.
26. **Growth** (R29). The tree and the history with 0, a few and 300 files, and with 200 versions of one file.
27. **An unseen draft survives** (R2). Given somebody deletes a file or a folder, when a colleague starts a closed draft
    in it at that moment, then nothing is deleted and the answer says that the draft changed.
28. **A folder is not its texts** (R30). A new folder with a waiting text is approved: the text still waits and is not
    served. A folder that was off is approved: it serves what was approved before and nothing else.

## Permissions and isolation

- Reading: `ai:knowledge:read`. Everything else: `ai:knowledge:manage`; approving a file also needs a recent sign-in,
  as approving a folder does today. AI agents hold neither.
- The organization comes from the signed-in person and is in every statement. Another organization's id answers 404.
- Threats: text an approver has not seen (approval names one version, under the folder's lock); self-approval through
  a colleague, an edit, a move or a restore (R6); a wider audience through a move (R9, R2); orders to a model in a name
  (R8); file names and text as markup (shown as text, preview sanitised, no request to another site); a credential at rest in a draft (named at
  once, never sent, deleted with the draft); large bodies (cut off while reading).
- Audit: `ai_knowledge.draft_started`, `draft_discarded`, `document_sent`, `document_renamed`, `document_restored`,
  `document_moved`, `document_approved`, `document_rejected`, and the existing entries.

## Data

- Migration: table `ai_knowledge_drafts` (the text encrypted, and covered by the key rotation); on `ai_knowledge_documents` the columns `content`, `rejected_reason` and
  `approved_digest` (nullable) and `authors` (default empty). No row is changed.
- Existing data: unchanged. `authors` empty means the creator is the only author.
- Size: at most 2,000 files an organization; the file list is one query without text.

## Interface

`/api/v1/ai/knowledge`: `GET /files?q=`, `POST /files`, `GET|DELETE /files/{id}`, `PATCH /files/{id}` (rename or move), `GET /files/{id}/versions/{version_id}`,
`PUT|DELETE /files/{id}/draft`, `POST /files/{id}/draft` (restore a version), `POST /files/{id}/versions` (send for
approval), `POST /files/{id}/{approve,reject}`,
`GET /sources/{id}/readers`; `POST /preview` takes `draft_file_ids` and works without an AI agent (organization
folders, normal text). Existing routes keep working.

States: Draft, Waiting, Held back, Rejected, In use, Off. Folder questions: "Who may read it?" Everyone in the
organization / Only some teams. "How sensitive is the text?" Normal / Sensitive.

**The editor is an editor library** (CodeMirror 6: state, view and commands), with our own colours for Markdown instead of
its language packages. A plain text field over a coloured copy of the text was built and measured first, and
lost: with 256 KB in 5,000 lines it was slower at every place in the text, on a desktop and on a slowed phone, and the
copy drifted from the text when the font arrived late. The library draws only the lines on screen and has one layer, so
nothing can drift. It is loaded with this page only. Tab leaves the editor. Because only visible lines are in the page,
finding in the file is ours and not the browser's.

## Out of scope

- Two people typing in one text at the same moment.
- Which AI jobs read knowledge: this page states what is true and changes nothing there.
- Folders inside folders, pictures in files.

## Open questions

| Question | Answer |
|---|---|
| May a draft hold a credential? | Yes, until sent. Refusing to save would lose the text, or push it into the browser. |
| Are drafts personal? | No, one a file. Two private drafts of one file end in one person's work being lost. |

## Tests

Server, on a real database: `ai_knowledge_files_db_test.go` in `internal/infra/postgres` and in
`internal/infra/http/routes`.

| Scenario | Test |
|---|---|
| 1, 2 | `TestKnowledgeFiles_DraftReachesOnlyItsWriter` |
| 3 | `TestKnowledgeFiles_TwoPeopleSave`, `TestKnowledgeFileRoutes_DB` |
| 4, 11 | `TestKnowledgeFiles_SendThenApprove` |
| 5 | `TestKnowledgeFiles_CredentialStaysInTheDraft` |
| 6 | `TestKnowledgeFiles_EveryWriterIsAnAuthor` |
| 7 | `TestKnowledgeFiles_MovingEndsTheApproval` |
| 8 | `TestKnowledgeFiles_RenamingNeedsApproval` |
| 9, 14 | `TestKnowledgeFiles_RestoreAndRebuild` |
| 10, 20 | `TestKnowledgeFiles_DecideOneOfTwo` |
| 12 | `TestKnowledgeFiles_ReaderSeesTextInUse`, `TestKnowledgeFileRoutes_DB` |
| 13 | `TestKnowledgeFiles_OtherOrganization`, `TestKnowledgeFileRoutes_DB` |
| 15 | `TestKnowledgeFiles_Limits` |
| 18 (text check) | `TestKnowledgeFileRoutes_DB` |
| 21 | `TestKnowledgeFiles_HiddenDraftNamesItsWriter`, `TestKnowledgeFiles_DraftSealedAndNotSearchable` |
| 23 | `TestKnowledgeFiles_ApprovalIsForTheTextRead`, `TestKnowledgeFileRoutes_DB` |
| 24 | `TestKnowledgeFiles_TwoApproversAtOnce` |
| 25 | `TestKnowledgeFiles_ChangedRowIsNotServed` |
| 26 (server) | `TestKnowledgeFiles_ManyFilesAndVersions` |
| 27 | `TestKnowledgeFiles_DeletingSparesAnUnseenDraft` |
| 28 | `TestKnowledgeFolderApprovalApprovesNoText_DB`, `TestAIKnowledge_ApproveRacingAddDocument` |
| 16, 17, 18, 22 (page), also 3, 10, 12, 21, 23, 26 | `web/src/features/ai-knowledge/components/__tests__/knowledge-workspace.test.tsx` |
| 17, 22 (saving) | `draft-saver.test.ts`, `unsaved-copy.test.ts` in `web/src/components/document-workspace/lib/__tests__` |
| 19 | `web/src/components/ui/markdown-preview-xss.test.tsx`, `web/src/lib/sanitize-markdown.test.ts` |
