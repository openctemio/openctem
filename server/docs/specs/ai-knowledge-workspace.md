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
- **R2.** Only people with `ai_knowledge:manage` see drafts. In a team folder a draft is open only to members of the
  folder's teams, to people who wrote in it, and to the organization owner. Others learn that a draft exists, nothing
  more, and cannot replace, send or move it.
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
- **R12.** With `ai_knowledge:read` alone a person reads text in use, in folders for everybody or for their teams.
- **R13.** The answer to "who reads this" is worked out from the same rules as retrieval.
- **R14.** Limits count drafts: 256 KB a file, 50 MB and 2,000 files an organization.
- **R15.** Each change has an audit entry with ids, version and size, never text. Autosaving writes one entry when a
  person starts on a draft, not one for each save.

Page

- **R16.** `/settings/ai/knowledge`. The old tab and its links lead there. Files are found by name or text, stand in
  their folder with their state in words, and several can be open.
- **R17.** *New file* opens an empty page or a template and nothing else is asked when a folder exists. A folder asks
  two questions: who may read it, and how sensitive the text is.
- **R18.** Write, Split and Preview, with line numbers, Markdown colours and scrolling together. Tab leaves the editor.
- **R19.** Text is saved without pressing anything. When saving fails, the text stays in this browser until it is
  saved, and is offered again. Signing out or changing organization removes that copy.
- **R20.** The page says what is saved, which version is in use, who reads it and how large it is.
- **R21.** Several `.md` and `.txt` files can be added at once; each shows its own result. An existing name becomes a
  draft of that file, never a silent replacement.
- **R22.** Find in the file, an outline of headings, shortcuts in the tooltips, the next file waiting for me.
- **R23.** The folder tree, the editor and the comparison know nothing about knowledge: file kinds, limits, states and
  actions are given to them from outside, so other sets of texts can use them.
- **R25.** The preview loads nothing from another site: a picture in the text shows as its description and address.
- **R26.** This page takes documents only. A `SKILL.md` is not added; the page says that documents are facts an AI looks
  up, not instructions it follows.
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
12. **Reader** (R12). Gets text in use of an organization folder; a team folder's text only as a member; never a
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

## Permissions and isolation

- Reading: `ai_knowledge:read`. Everything else: `ai_knowledge:manage`; approving a file also needs a recent sign-in,
  as approving a folder does today. AI agents hold neither.
- The organization comes from the signed-in person and is in every statement. Another organization's id answers 404.
- Threats: text an approver has not seen (approval names one version, under the folder's lock); self-approval through
  a colleague, an edit, a move or a restore (R6); a wider audience through a move (R9, R2); orders to a model in a name
  (R8); file names and text as markup (shown as text, preview sanitised, no request to another site); a credential at rest in a draft (named at
  once, never sent, deleted with the draft); large bodies (cut off while reading).
- Audit: `ai_knowledge.draft_started`, `draft_discarded`, `document_sent`, `document_renamed`, `document_restored`,
  `document_moved`, `document_approved`, `document_rejected`, and the existing entries.

## Data

- Migration: table `ai_knowledge_drafts`; on `ai_knowledge_documents` the columns `content` and `rejected_reason`
  (nullable) and `authors` (default empty). No row is changed.
- Existing data: unchanged. `authors` empty means the creator is the only author.
- Size: at most 2,000 files an organization; the file list is one query without text.

## Interface

`/api/v1/ai/knowledge`: `GET /files?q=`, `POST /files`, `GET|DELETE /files/{id}`, `GET /files/{id}/versions/{version_id}`,
`PUT|DELETE /files/{id}/draft`, `POST /files/{id}/{send,rename,move,restore,approve,reject}`,
`GET /sources/{id}/readers`; `POST /preview` takes `draft_file_ids` and works without an AI agent (organization
folders, normal text); `POST /sources/{id}/approve` takes `folder_only`. Existing routes keep working.

States: Draft, Waiting, Held back, Rejected, In use, Off. Folder questions: "Who may read it?" Everyone in the
organization / Only some teams. "How sensitive is the text?" Normal / Sensitive.

**The editor is a plain text field** with a coloured copy of the text and line numbers behind it, not an editor
library. It keeps what the browser gives for nothing: undo, input methods for Vietnamese, spelling, phone selection,
screen readers and a Tab key that leaves the field. It adds no dependency and needs no exception in the content
security policy. An editor library (measured: 114 KB compressed, 124 KB with comparison) would mostly bring back what the
browser already does here.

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

Filled in by the pull requests that deliver them.
