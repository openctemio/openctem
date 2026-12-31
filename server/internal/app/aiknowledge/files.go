package aiknowledge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/crypto"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The knowledge workspace (docs/specs/ai-knowledge-workspace.md): files with
// one encrypted draft each, sent, approved, moved and restored one by one.

// MaxPreviewDrafts bounds the drafts one question may include.
const MaxPreviewDrafts = 20

const maxSearchRunes = 100

// ErrDraftHidden: the file has a draft this person may not open.
var ErrDraftHidden = fmt.Errorf("%w: somebody else is working on a draft of this file", shared.ErrForbidden)

// SetEncryptor wires the key drafts are stored under. Without it a draft is
// neither saved nor read.
func (s *Service) SetEncryptor(e crypto.Encryptor) { s.enc = crypto.OrRefuse(e) }

// Viewer is a person reading the workspace. Without Manage they see text in
// use only.
type Viewer struct {
	Actor
	Manage bool
}

// DraftInfo is a draft as a person may see it.
type DraftInfo struct {
	// Hidden: the person may not open it; only who works on it is told.
	Hidden bool
	// Mine: the person wrote in it.
	Mine bool
	*kdom.Draft
}

// File is a document with its versions and its draft.
type File struct {
	ID       shared.ID
	SourceID shared.ID
	// Title is the name AI agents see, or the newest one when none do.
	Title      string
	InUse      *kdom.Document
	Waiting    *kdom.Document
	Rejected   *kdom.Document
	Draft      *DraftInfo
	CanApprove bool
	// Versions is the history (detail reads only), newest first.
	Versions []*kdom.Document
}

// Tree is what a person may see of the workspace.
type Tree struct {
	Files []*File
	Names map[shared.ID]string
}

// folders is what decides who sees which file.
type folders struct {
	list   []*kdom.Source
	byID   map[shared.ID]*kdom.Source
	member map[shared.ID]bool
}

func (s *Service) folders(ctx context.Context, a Actor) (*folders, error) {
	list, err := s.repo.ListSources(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	mine, err := s.repo.MemberSources(ctx, a.TenantID, a.UserID)
	if err != nil {
		return nil, err
	}
	f := &folders{list: list, byID: make(map[shared.ID]*kdom.Source, len(list)), member: make(map[shared.ID]bool, len(mine))}
	for _, x := range list {
		f.byID[x.ID] = x
	}
	for _, id := range mine {
		f.member[id] = true
	}
	return f, nil
}

// open reports a folder the person belongs to.
func (f *folders) open(a Actor, id shared.ID) bool {
	src := f.byID[id]
	return src != nil && (src.Visibility == kdom.VisibilityOrganization || a.Owner || f.member[id])
}

// readable reports a folder whose texts in use the person reads without managing
// the knowledge. A restricted folder is read only by the teams it names: one open to
// the whole organization stays with those who manage it.
func (f *folders) readable(a Actor, id shared.ID) bool {
	return f.open(a, id) && f.byID[id].Status == kdom.SourceApproved && f.byID[id].ForMembers()
}

func (f *folders) opensDraft(a Actor, d *kdom.Draft) bool {
	return f.open(a, d.SourceID) || d.WrittenBy(a.UserID)
}

// openDrafts lists the files with a draft in a folder, when the person may open
// every one of them.
func (s *Service) openDrafts(ctx context.Context, a Actor, sourceID shared.ID) ([]shared.ID, error) {
	f, err := s.folders(ctx, a)
	if err != nil {
		return nil, err
	}
	list, err := s.repo.ListDrafts(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	var out []shared.ID
	for _, d := range list {
		if d.SourceID != sourceID {
			continue
		}
		if !f.opensDraft(a, d) {
			return nil, ErrDraftHidden
		}
		out = append(out, d.FileID)
	}
	return out, nil
}

// file assembles a file from its versions (newest first) and draft.
func (f *folders) file(v Viewer, id shared.ID, versions []*kdom.Document, draft *kdom.Draft, allowSelf bool) *File {
	out := &File{ID: id}
	newest := 0
	for _, d := range versions {
		newest = max(newest, d.Version)
		out.SourceID = d.SourceID
		switch {
		case d.Status == kdom.DocumentApproved:
			out.InUse = d
		case d.Status == kdom.DocumentPending && out.Waiting == nil:
			out.Waiting = d
		case d.Status == kdom.DocumentRejected && d.Version == newest:
			out.Rejected = d
		}
	}
	src := f.byID[out.SourceID]
	if !v.Manage {
		if out.InUse == nil || src == nil || !f.readable(v.Actor, src.ID) {
			return nil
		}
		return &File{ID: id, SourceID: src.ID, Title: out.InUse.Title, InUse: out.InUse, Versions: []*kdom.Document{out.InUse}}
	}
	for _, d := range []*kdom.Document{out.Rejected, out.Waiting, out.InUse} {
		if d != nil {
			out.Title = d.Title
		}
	}
	if out.Title == "" && len(versions) > 0 {
		out.Title = versions[0].Title
	}
	if draft != nil {
		out.SourceID = draft.SourceID
		if f.opensDraft(v.Actor, draft) {
			out.Draft = &DraftInfo{Draft: draft, Mine: draft.WrittenBy(v.UserID)}
			if len(versions) == 0 {
				out.Title = draft.Title
			}
		} else {
			out.Draft = &DraftInfo{Hidden: true, Draft: &kdom.Draft{UpdatedBy: draft.UpdatedBy, UpdatedAt: draft.UpdatedAt}}
		}
		src = f.byID[out.SourceID]
	}
	if w := out.Waiting; w != nil && src != nil && (src.Status == kdom.SourcePending || src.Status == kdom.SourceApproved) {
		own := w.WrittenBy(v.UserID) || src.Status == kdom.SourcePending && src.CreatedBy != nil && *src.CreatedBy == v.UserID
		out.CanApprove = allowSelf || !own
	}
	out.Versions = versions
	return out
}

func (s *Service) allowSelf(ctx context.Context, a Actor) bool {
	return a.Owner || !s.secondPersonRequired(ctx, a.TenantID)
}

func (s *Service) names(ctx context.Context, tenantID shared.ID, files []*File) (map[shared.ID]string, error) {
	var ids []shared.ID
	add := func(id *shared.ID) {
		if id != nil {
			ids = append(ids, *id)
		}
	}
	for _, f := range files {
		if f.Draft != nil {
			add(f.Draft.UpdatedBy)
		}
		for _, d := range f.Versions {
			add(d.CreatedBy)
			add(d.DecidedBy)
		}
	}
	return s.repo.UserNames(ctx, tenantID, dedupeIDs(ids))
}

// ListFiles lists the files the person may see. With a query: those whose
// name or text holds it, where a draft counts only for people who may open
// it, so neither a result nor its absence tells anybody else what it says.
func (s *Service) ListFiles(ctx context.Context, v Viewer, query string) (*Tree, error) {
	if err := v.valid(); err != nil {
		return nil, err
	}
	query = strings.TrimSpace(kdom.CleanText(query))
	if utf8.RuneCountInString(query) > maxSearchRunes {
		return nil, fmt.Errorf("%w: search is longer than %d characters", shared.ErrValidation, maxSearchRunes)
	}
	f, err := s.folders(ctx, v.Actor)
	if err != nil {
		return nil, err
	}
	docs, err := s.repo.ListFileVersions(ctx, v.TenantID)
	if err != nil {
		return nil, err
	}
	drafts := map[shared.ID]*kdom.Draft{}
	if v.Manage {
		list, err := s.repo.ListDrafts(ctx, v.TenantID)
		if err != nil {
			return nil, err
		}
		for _, d := range list {
			drafts[d.FileID] = d
		}
	}
	found := map[shared.ID]bool{}
	if query != "" {
		if found, err = s.search(ctx, v, f, query, drafts); err != nil {
			return nil, err
		}
	}
	versions := map[shared.ID][]*kdom.Document{}
	order := make([]shared.ID, 0, len(docs)+len(drafts))
	for _, d := range docs {
		if versions[d.LineageID] == nil {
			order = append(order, d.LineageID)
		}
		versions[d.LineageID] = append(versions[d.LineageID], d)
	}
	for id := range drafts {
		if versions[id] == nil {
			order = append(order, id)
		}
	}
	allowSelf := s.allowSelf(ctx, v.Actor)
	out := &Tree{Files: make([]*File, 0, len(order))}
	for _, id := range order {
		if query != "" && !found[id] {
			continue
		}
		if x := f.file(v, id, versions[id], drafts[id], allowSelf); x != nil {
			out.Files = append(out.Files, x)
		}
	}
	slices.SortFunc(out.Files, func(a, b *File) int {
		if c := strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)); c != 0 {
			return c
		}
		return strings.Compare(a.ID.String(), b.ID.String())
	})
	out.Names, err = s.names(ctx, v.TenantID, out.Files)
	return out, err
}

func (s *Service) search(ctx context.Context, v Viewer, f *folders, query string, drafts map[shared.ID]*kdom.Draft) (map[shared.ID]bool, error) {
	ids, err := s.repo.SearchFiles(ctx, v.TenantID, query, !v.Manage)
	if err != nil {
		return nil, err
	}
	found := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		found[id] = true
	}
	low := strings.ToLower(query)
	var read []shared.ID
	for id, d := range drafts {
		switch {
		case found[id] || !f.opensDraft(v.Actor, d):
		case strings.Contains(strings.ToLower(d.Title), low):
			found[id] = true
		default:
			read = append(read, id)
		}
	}
	err = s.repo.SealedDrafts(ctx, v.TenantID, read, func(id shared.ID, sealed string) error {
		text, err := s.enc.DecryptString(sealed)
		if err != nil {
			return fmt.Errorf("open knowledge draft: %w", err)
		}
		found[id] = strings.Contains(strings.ToLower(text), low)
		return nil
	})
	return found, err
}

// OpenFile is a file with its history and, when the person may open it, the
// draft's text.
type OpenFile struct {
	*File
	DraftText string
	Names     map[shared.ID]string
}

// GetFile reads one file.
func (s *Service) GetFile(ctx context.Context, v Viewer, id shared.ID) (*OpenFile, error) {
	if err := v.valid(); err != nil {
		return nil, err
	}
	f, err := s.folders(ctx, v.Actor)
	if err != nil {
		return nil, err
	}
	versions, err := s.repo.FileVersions(ctx, v.TenantID, id)
	if err != nil {
		return nil, err
	}
	var draft *kdom.Draft
	if v.Manage {
		if draft, err = s.repo.GetDraft(ctx, v.TenantID, id); err != nil {
			return nil, err
		}
	}
	if len(versions) == 0 && draft == nil {
		return nil, kdom.ErrDocumentNotFound
	}
	file := f.file(v, id, versions, draft, s.allowSelf(ctx, v.Actor))
	if file == nil {
		return nil, kdom.ErrDocumentNotFound
	}
	out := &OpenFile{File: file}
	if file.Draft != nil && !file.Draft.Hidden {
		if out.DraftText, err = s.enc.DecryptString(draft.Sealed); err != nil {
			return nil, fmt.Errorf("open knowledge draft: %w", err)
		}
	}
	out.Names, err = s.names(ctx, v.TenantID, []*File{file})
	return out, err
}

// VersionText is one version's text. Rebuilt: only its sections were kept, so
// spacing and the order of repeated headings may differ from what was written.
type VersionText struct {
	Document *kdom.Document
	Text     string
	Rebuilt  bool
	// Digest is what an approval of this text names.
	Digest string
	// Altered: the approved text was changed in the database; AI agents get
	// nothing of it until it is approved again.
	Altered bool
}

// ReadVersion reads the text of one version of a file the person may see.
func (s *Service) ReadVersion(ctx context.Context, v Viewer, fileID, versionID shared.ID) (*VersionText, error) {
	file, err := s.GetFile(ctx, v, fileID)
	if err != nil {
		return nil, err
	}
	if !v.Manage && file.InUse.ID != versionID {
		return nil, kdom.ErrDocumentNotFound
	}
	return s.versionText(ctx, v.TenantID, fileID, versionID)
}

func (s *Service) versionText(ctx context.Context, tenantID, fileID, versionID shared.ID) (*VersionText, error) {
	st, err := s.repo.ReadVersion(ctx, tenantID, fileID, versionID)
	if err != nil {
		return nil, err
	}
	out := &VersionText{Document: st.Document, Digest: st.Digest, Altered: st.Altered}
	if st.Content != nil {
		out.Text = *st.Content
		return out, nil
	}
	out.Text, out.Rebuilt = kdom.Join(st.Chunks), true
	return out, nil
}

// SavedDraft is the result of a save. Secret names a credential the text
// seems to hold: it is kept in the draft, and refused when the draft is sent.
type SavedDraft struct {
	FileID   shared.ID
	Revision int
	Bytes    int
	Secret   *SecretError
	// Removed counts characters nobody sees that were left out.
	Removed int
}

func cleanTitle(title string) (string, error) {
	title = strings.TrimSpace(kdom.Normalize(title))
	if title == "" || utf8.RuneCountInString(title) > 200 || strings.ContainsRune(title, '\n') {
		return "", fmt.Errorf("%w: title must be 1 to 200 characters on one line", shared.ErrValidation)
	}
	return title, nil
}

func findSecret(text string) *SecretError {
	if spans := safetext.FindSecrets(text); len(spans) > 0 {
		return &SecretError{Line: strings.Count(text[:spans[0].Start], "\n") + 1, Kind: spans[0].Kind}
	}
	return nil
}

// writeDraft checks, seals and stores a draft's text.
func (s *Service) writeDraft(ctx context.Context, a Actor, w kdom.DraftWrite, text string, oldBytes int) (*SavedDraft, bool, error) {
	title, err := cleanTitle(w.Title)
	if err != nil {
		return nil, false, err
	}
	// The name is shown in lists and stored readable, so it never holds one.
	if findSecret(title) != nil {
		return nil, false, fmt.Errorf("%w: the name holds a credential", shared.ErrValidation)
	}
	if len(text) > kdom.MaxDocumentBytes*2 {
		return nil, false, ErrTooLarge
	}
	clean := kdom.CleanText(text)
	if len(clean) > kdom.MaxDocumentBytes {
		return nil, false, ErrTooLarge
	}
	u, err := s.repo.Usage(ctx, a.TenantID)
	if err != nil {
		return nil, false, err
	}
	if (w.NewFile && u.Documents >= MaxDocuments) || u.Bytes-int64(oldBytes)+int64(len(clean)) > MaxBytes {
		return nil, false, ErrQuota
	}
	w.TenantID, w.By, w.Title, w.Bytes = a.TenantID, a.UserID, title, len(clean)
	if w.Sealed, err = s.enc.EncryptString(clean); err != nil {
		return nil, false, fmt.Errorf("seal knowledge draft: %w", err)
	}
	joined, err := s.repo.WriteDraft(ctx, w)
	if err != nil {
		return nil, false, err
	}
	unix := strings.ReplaceAll(text, "\r\n", "\n")
	return &SavedDraft{FileID: w.FileID, Revision: w.Revision + 1, Bytes: len(clean), Secret: findSecret(clean),
		Removed: utf8.RuneCountInString(unix) - utf8.RuneCountInString(clean)}, joined, nil
}

// CreateFile starts a file as a draft in a folder.
func (s *Service) CreateFile(ctx context.Context, a Actor, sourceID shared.ID, title, text string, actx auditapp.AuditContext) (*SavedDraft, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	f, err := s.folders(ctx, a)
	if err != nil {
		return nil, err
	}
	src := f.byID[sourceID]
	if src == nil {
		return nil, kdom.ErrSourceNotFound
	}
	out, _, err := s.writeDraft(ctx, a, kdom.DraftWrite{FileID: shared.NewID(), SourceID: sourceID, NewFile: true, Title: title}, text, 0)
	if err != nil {
		return nil, err
	}
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDraftStarted, src, out.FileID, "Knowledge draft started", map[string]any{metaBytes: out.Bytes})
	return out, nil
}

func (s *Service) logFile(ctx context.Context, actx auditapp.AuditContext, action audit.Action, src *kdom.Source, fileID shared.ID,
	msg string, meta map[string]any,
) {
	if meta == nil {
		meta = map[string]any{}
	}
	meta["file_id"] = fileID.String()
	s.log(ctx, actx, action, src.ID, src.Name, msg, meta)
}

// editable reads a file for a change to its draft or place, and refuses when
// it has a draft the person may not open.
func (s *Service) editable(ctx context.Context, a Actor, id shared.ID) (*OpenFile, *kdom.Source, error) {
	if err := a.valid(); err != nil {
		return nil, nil, err
	}
	file, err := s.GetFile(ctx, Viewer{Actor: a, Manage: true}, id)
	if err != nil {
		return nil, nil, err
	}
	if file.Draft != nil && file.Draft.Hidden {
		return nil, nil, ErrDraftHidden
	}
	src, err := s.repo.GetSource(ctx, a.TenantID, file.SourceID)
	return file, src, err
}

// draftRevision is the draft the person was allowed to open (0: none).
func (f *OpenFile) draftRevision() int {
	if f.Draft == nil {
		return 0
	}
	return f.Draft.Revision
}

// SaveDraftInput is a draft as its writer has it. Revision is the one it was
// opened at (0: the file has no draft yet).
type SaveDraftInput struct {
	Revision int
	Title    string
	Text     string
}

// SaveDraft stores a file's draft. Somebody else's later save is never
// overwritten: the revision must be the stored one.
func (s *Service) SaveDraft(ctx context.Context, a Actor, id shared.ID, in SaveDraftInput, actx auditapp.AuditContext) (*SavedDraft, error) {
	file, src, err := s.editable(ctx, a, id)
	if err != nil {
		return nil, err
	}
	return s.replaceDraft(ctx, a, file, src, in, nil, audit.ActionAIKnowledgeDraftStarted, "Knowledge draft started", actx)
}

// replaceDraft writes the draft and records it: a save once per person, any
// other action each time.
func (s *Service) replaceDraft(ctx context.Context, a Actor, file *OpenFile, src *kdom.Source, in SaveDraftInput, from *shared.ID,
	action audit.Action, msg string, actx auditapp.AuditContext,
) (*SavedDraft, error) {
	old := 0
	if file.Draft != nil {
		old = file.Draft.Bytes
	}
	out, joined, err := s.writeDraft(ctx, a, kdom.DraftWrite{FileID: file.ID, SourceID: file.SourceID, Revision: in.Revision,
		Title: in.Title, From: from}, in.Text, old)
	if err != nil {
		return nil, err
	}
	if joined || action != audit.ActionAIKnowledgeDraftStarted {
		s.logFile(ctx, actx, action, src, file.ID, msg, map[string]any{metaBytes: out.Bytes})
	}
	return out, nil
}

// Rename gives a file a new name in its draft: the name is part of what an
// AI agent reads, so it is approved like the text.
func (s *Service) Rename(ctx context.Context, a Actor, id shared.ID, title string, revision int, actx auditapp.AuditContext) (*SavedDraft, error) {
	file, src, err := s.editable(ctx, a, id)
	if err != nil {
		return nil, err
	}
	text := file.DraftText
	var from *shared.ID
	if file.Draft == nil {
		base := file.Versions[0]
		vt, err := s.versionText(ctx, a.TenantID, id, base.ID)
		if err != nil {
			return nil, err
		}
		text, from = vt.Text, &base.ID
	}
	return s.replaceDraft(ctx, a, file, src, SaveDraftInput{Revision: revision, Title: title, Text: text}, from,
		audit.ActionAIKnowledgeDocumentRenamed, "Knowledge file renamed in its draft", actx)
}

// Restore copies an old version into the draft. An open draft is replaced
// only when its revision is named.
func (s *Service) Restore(ctx context.Context, a Actor, id, versionID shared.ID, revision int, actx auditapp.AuditContext) (*SavedDraft, error) {
	file, src, err := s.editable(ctx, a, id)
	if err != nil {
		return nil, err
	}
	vt, err := s.versionText(ctx, a.TenantID, id, versionID)
	if err != nil {
		return nil, err
	}
	return s.replaceDraft(ctx, a, file, src, SaveDraftInput{Revision: revision, Title: vt.Document.Title, Text: vt.Text}, &versionID,
		audit.ActionAIKnowledgeDocumentRestored, "Old version restored as a draft", actx)
}

// DiscardDraft deletes a draft.
func (s *Service) DiscardDraft(ctx context.Context, a Actor, id shared.ID, revision int, actx auditapp.AuditContext) error {
	_, src, err := s.editable(ctx, a, id)
	if err != nil {
		return err
	}
	if err := s.repo.DiscardDraft(ctx, a.TenantID, id, revision); err != nil {
		return err
	}
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDraftDiscarded, src, id, "Knowledge draft discarded", nil)
	return nil
}

// prepareVersion checks a text and cuts it for retrieval: it refuses
// credentials and holds back text that reads like orders to a model.
func prepareVersion(title, text string) (kdom.NewDocument, error) {
	none := kdom.NewDocument{}
	title, err := cleanTitle(title)
	if err != nil {
		return none, err
	}
	if len(text) > kdom.MaxDocumentBytes*2 {
		return none, ErrTooLarge
	}
	content := kdom.CleanText(text)
	if len(content) > kdom.MaxDocumentBytes {
		return none, ErrTooLarge
	}
	plain := kdom.Normalize(content)
	if plain == "" {
		return none, ErrEmptyDocument
	}
	for _, v := range []string{title, content, plain} {
		if se := findSecret(v); se != nil {
			return none, se
		}
	}
	chunks, ok := kdom.Split(plain)
	if !ok {
		return none, ErrTooLarge
	}
	sum := sha256.Sum256([]byte(plain))
	doc := &kdom.Document{ID: shared.NewID(), Title: title, ContentSHA256: "sha256:" + hex.EncodeToString(sum[:]), Bytes: len(content)}
	if injected(title, chunks) {
		doc.Quarantined, doc.QuarantineReason = true, kdom.QuarantinePromptInjection
	}
	return kdom.NewDocument{Document: doc, Content: content, Chunks: chunks}, nil
}

// Send turns the draft the person sees into the next version, which waits
// for approval while the version in use keeps serving.
func (s *Service) Send(ctx context.Context, a Actor, id shared.ID, revision int, actx auditapp.AuditContext) (*kdom.Document, error) {
	file, src, err := s.editable(ctx, a, id)
	if err != nil {
		return nil, err
	}
	if file.Draft == nil || file.Draft.Revision != revision {
		return nil, kdom.ErrDraftChanged
	}
	in, err := prepareVersion(file.Draft.Title, file.DraftText)
	if err != nil {
		return nil, err
	}
	by := a.UserID
	d := in.Document
	d.TenantID, d.LineageID, d.CreatedBy = a.TenantID, id, &by
	if err := s.repo.SendDraft(ctx, in, revision); err != nil {
		return nil, err
	}
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDocumentSent, src, id, "Knowledge file sent for approval", versionMeta(d))
	return d, nil
}

func versionMeta(d *kdom.Document) map[string]any {
	return map[string]any{"document_id": d.ID.String(), "version": d.Version, metaBytes: d.Bytes, "chunks": d.Chunks,
		"quarantined": d.Quarantined, "content_sha256": d.ContentSHA256}
}

// Move puts a file in another folder, where it waits for approval again.
func (s *Service) Move(ctx context.Context, a Actor, id, to shared.ID, actx auditapp.AuditContext) error {
	file, src, err := s.editable(ctx, a, id)
	if err != nil {
		return err
	}
	dest, err := s.repo.GetSource(ctx, a.TenantID, to)
	if err != nil {
		return err
	}
	if err := s.repo.MoveFile(ctx, a.TenantID, id, to, a.UserID, file.draftRevision()); err != nil {
		return err
	}
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDocumentMoved, dest, id, "Knowledge file moved; it waits for approval again",
		map[string]any{"from_source_id": src.ID.String(), "from_visibility": string(src.Visibility), "to_visibility": string(dest.Visibility)})
	return nil
}

// ApproveFile approves the one version the person looked at, if its folder,
// name and text still have the digest they came with.
func (s *Service) ApproveFile(ctx context.Context, a Actor, id, versionID shared.ID, digest string, ackQuarantine bool,
	actx auditapp.AuditContext,
) error {
	if err := a.valid(); err != nil {
		return err
	}
	if digest == "" {
		return fmt.Errorf("%w: name the digest of the text you read", shared.ErrValidation)
	}
	d, src, err := s.version(ctx, a.TenantID, id, versionID)
	if err != nil {
		return err
	}
	self, err := s.repo.ApproveVersion(ctx, kdom.VersionDecision{TenantID: a.TenantID, FileID: id, VersionID: versionID, By: a.UserID,
		Digest: digest, AllowSelf: s.allowSelf(ctx, a), AckQuarantine: ackQuarantine})
	switch {
	case errors.Is(err, kdom.ErrSelfDecision):
		return ErrSelfApproval
	case errors.Is(err, kdom.ErrNeedsAck):
		return ErrQuarantineAck
	case err != nil:
		return err
	}
	meta := versionMeta(d)
	meta["self_approved"], meta["approved_digest"] = self, digest
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDocumentApproved, src, id, "Knowledge file approved for AI agents", meta)
	return nil
}

// RejectFile rejects the one version the person looked at, with a reason its
// writers see.
func (s *Service) RejectFile(ctx context.Context, a Actor, id, versionID shared.ID, reason string, actx auditapp.AuditContext) error {
	if err := a.valid(); err != nil {
		return err
	}
	reason, err := cleanReason(reason)
	if err != nil {
		return err
	}
	d, src, err := s.version(ctx, a.TenantID, id, versionID)
	if err != nil {
		return err
	}
	if err := s.repo.RejectVersion(ctx, kdom.VersionDecision{TenantID: a.TenantID, FileID: id, VersionID: versionID, By: a.UserID,
		Reason: reason}); err != nil {
		return err
	}
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDocumentRejected, src, id, "Knowledge file rejected", versionMeta(d))
	return nil
}

func (s *Service) version(ctx context.Context, tenantID, id, versionID shared.ID) (*kdom.Document, *kdom.Source, error) {
	d, err := s.repo.GetDocument(ctx, tenantID, versionID)
	if err != nil {
		return nil, nil, err
	}
	if d.LineageID != id {
		return nil, nil, kdom.ErrDocumentNotFound
	}
	src, err := s.repo.GetSource(ctx, tenantID, d.SourceID)
	return d, src, err
}

// DeleteFile deletes a file with its versions and its draft.
func (s *Service) DeleteFile(ctx context.Context, a Actor, id shared.ID, actx auditapp.AuditContext) error {
	file, src, err := s.editable(ctx, a, id)
	if err != nil {
		return err
	}
	if err := s.repo.DeleteFile(ctx, a.TenantID, id, file.draftRevision()); err != nil {
		return err
	}
	s.logFile(ctx, actx, audit.ActionAIKnowledgeDocumentDeleted, src, id, "Knowledge document deleted", nil)
	return nil
}

// Readers lists the active AI agents that retrieve from a folder once its
// files are approved, by the rules retrieval uses.
func (s *Service) Readers(ctx context.Context, v Viewer, sourceID shared.ID) ([]kdom.Reader, error) {
	if err := v.valid(); err != nil {
		return nil, err
	}
	f, err := s.folders(ctx, v.Actor)
	if err != nil {
		return nil, err
	}
	src := f.byID[sourceID]
	if src == nil || (!v.Manage && !f.readable(v.Actor, sourceID)) {
		return nil, kdom.ErrSourceNotFound
	}
	all, err := s.repo.SourceReaders(ctx, v.TenantID, sourceID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(r kdom.Reader) bool {
		top, ok := MaxClassFor(aidom.DataClass(r.Ceiling))
		return !ok || (src.Class == kdom.ClassRestricted && top != kdom.ClassRestricted) ||
			(src.Visibility == kdom.VisibilityTeams && !r.Member)
	}), nil
}

// TryInput is a question a person tries. A nil AIAgentID asks as an AI agent
// in no team that may read normal text.
type TryInput struct {
	Query        string
	AIAgentID    *shared.ID
	DraftFileIDs []shared.ID
}

// metaBytes is the size in an audit entry.
const metaBytes = "bytes"

// Try shows which passages an AI agent would get. Drafts the person wrote in
// may take part; no model is called and nothing is stored.
func (s *Service) Try(ctx context.Context, a Actor, in TryInput) ([]kdom.Hit, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	rt := kdom.Retriever{TenantID: a.TenantID, MaxClass: kdom.ClassInternal}
	if in.AIAgentID != nil {
		aiAgent, err := s.previewAIAgent(ctx, a.TenantID, *in.AIAgentID)
		if err != nil {
			return nil, err
		}
		top, ok := MaxClassFor(aiAgent.DataClassCeiling)
		if !ok {
			return nil, nil
		}
		rt.AIAgentID, rt.MaxClass = aiAgent.ID, top
	}
	if len(in.DraftFileIDs) > MaxPreviewDrafts {
		return nil, fmt.Errorf("%w: at most %d drafts", shared.ErrValidation, MaxPreviewDrafts)
	}
	var drafts []kdom.DraftPassages
	for _, id := range dedupeIDs(in.DraftFileIDs) {
		d, err := s.repo.GetDraft(ctx, a.TenantID, id)
		if err != nil {
			return nil, err
		}
		if d == nil || !d.WrittenBy(a.UserID) {
			return nil, kdom.ErrDocumentNotFound
		}
		text, err := s.enc.DecryptString(d.Sealed)
		if err != nil {
			return nil, fmt.Errorf("open knowledge draft: %w", err)
		}
		chunks, ok := kdom.Split(kdom.Normalize(text))
		if !ok {
			return nil, ErrTooLarge
		}
		drafts = append(drafts, kdom.DraftPassages{FileID: id, SourceID: d.SourceID, Title: d.Title, Chunks: chunks})
	}
	if len(kdom.Terms(in.Query)) == 0 {
		return nil, nil
	}
	return s.repo.SearchWithDrafts(ctx, rt, in.Query, 8, drafts)
}
