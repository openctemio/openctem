package aiknowledge

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The knowledge workspace: a file is a document with all its versions (its
// lineage) and at most one draft (docs/specs/ai-knowledge-workspace.md).

// Workspace errors.
var (
	// ErrTextChanged: what waits is not what the approver read.
	ErrTextChanged   = fmt.Errorf("%w: the text changed while it was read", ErrStateChanged)
	ErrDraftChanged  = fmt.Errorf("%w: the draft changed", shared.ErrConflict)
	ErrFileNameTaken = fmt.Errorf("%w: a file with this name exists in the folder", shared.ErrConflict)
	ErrSelfDecision  = fmt.Errorf("%w: a second person must approve this version", shared.ErrForbidden)
	ErrNeedsAck      = fmt.Errorf("%w: the version is held back", shared.ErrConflict)
	ErrFolderOff     = fmt.Errorf("%w: the folder is rejected or disabled", shared.ErrConflict)
)

// Draft is a file's unsent text. Sealed is the text as stored; only the
// service opens it.
type Draft struct {
	TenantID  shared.ID
	FileID    shared.ID
	SourceID  shared.ID
	Title     string
	Sealed    string
	Bytes     int
	Revision  int
	Authors   []shared.ID
	CreatedBy *shared.ID
	UpdatedBy *shared.ID
	CreatedAt time.Time
	UpdatedAt time.Time
}

// WrittenBy reports a person who wrote in the draft.
func (d *Draft) WrittenBy(user shared.ID) bool { return slices.Contains(d.Authors, user) }

// WrittenBy reports a person whose work the version holds: its creator,
// everybody who wrote in the draft it came from, and whoever moved the file.
func (d *Document) WrittenBy(user shared.ID) bool {
	return d.CreatedBy != nil && *d.CreatedBy == user || slices.Contains(d.Authors, user)
}

// DraftWrite creates (Revision 0) or replaces (the revision it was read at)
// a file's draft.
type DraftWrite struct {
	TenantID shared.ID
	FileID   shared.ID
	SourceID shared.ID
	By       shared.ID
	Revision int
	Title    string
	Sealed   string
	Bytes    int
	// NewFile: the file has no version yet and must not exist.
	NewFile bool
	// From names a version the text was taken from: its authors stay authors
	// unless it has been approved.
	From *shared.ID
}

// VersionDecision approves or rejects one version of a file.
type VersionDecision struct {
	TenantID  shared.ID
	FileID    shared.ID
	VersionID shared.ID
	By        shared.ID
	// Digest is what the approver read (StoredText.Digest).
	Digest string
	// AllowSelf: a person may approve what they wrote (the owner, or an
	// organization without the second-person rule).
	AllowSelf     bool
	AckQuarantine bool
	Reason        string
}

// StoredText is a version's text: as written, or its chunks when it was
// stored before the text was kept.
type StoredText struct {
	Document *Document
	Content  *string
	Chunks   []Chunk
	// Digest covers folder, name, text and chunks: what an approval is given to.
	Digest string
	// Altered: approved, and no longer what was approved. Nothing of it is
	// retrieved.
	Altered bool
}

// Reader is an AI agent and what decides whether it may retrieve a folder.
type Reader struct {
	ID      shared.ID
	Name    string
	Ceiling string
	// Member: in one of the folder's teams.
	Member bool
}

// DraftPassages is a draft tried in a question instead of its file's version
// in use.
type DraftPassages struct {
	FileID   shared.ID
	SourceID shared.ID
	Title    string
	Chunks   []Chunk
}

// FileStore stores the files of the workspace. Every method is
// tenant-scoped; every change locks the folder, as an approval does.
type FileStore interface {
	// ListFileVersions lists the version in use, the waiting ones and the last
	// rejected one of each file, newest first.
	ListFileVersions(ctx context.Context, tenantID shared.ID) ([]*Document, error)
	// FileVersions lists the versions of one file, newest first.
	FileVersions(ctx context.Context, tenantID, fileID shared.ID) ([]*Document, error)
	// ListDrafts lists the drafts without their text.
	ListDrafts(ctx context.Context, tenantID shared.ID) ([]*Draft, error)
	// GetDraft reads a file's draft; nil without an error when it has none.
	GetDraft(ctx context.Context, tenantID, fileID shared.ID) (*Draft, error)
	// SealedDrafts calls fn with the stored text of each named draft.
	SealedDrafts(ctx context.Context, tenantID shared.ID, fileIDs []shared.ID, fn func(fileID shared.ID, sealed string) error) error
	// MemberSources lists the folders of the user's teams.
	MemberSources(ctx context.Context, tenantID, userID shared.ID) ([]shared.ID, error)
	// UserNames names members of the organization.
	UserNames(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]string, error)
	// SearchFiles finds files whose name or stored text matches; inUseOnly
	// looks at versions in use only.
	SearchFiles(ctx context.Context, tenantID shared.ID, query string, inUseOnly bool) ([]shared.ID, error)
	ReadVersion(ctx context.Context, tenantID, fileID, versionID shared.ID) (*StoredText, error)

	// WriteDraft stores a draft and reports whether By is new to it.
	WriteDraft(ctx context.Context, w DraftWrite) (joined bool, err error)
	DiscardDraft(ctx context.Context, tenantID, fileID shared.ID, revision int) error
	// SendDraft turns the draft into the file's next waiting version.
	SendDraft(ctx context.Context, in NewDocument, revision int) error
	// MoveFile moves every version and the draft; the version in use waits
	// for approval again. draftRevision is the draft the mover was allowed to
	// open (0: none); another one refuses the move.
	MoveFile(ctx context.Context, tenantID, fileID, to, by shared.ID, draftRevision int) error
	// ApproveVersion approves one waiting version if it still has the digest
	// the approver read, and a waiting folder with it. It reports whether By approved their own work.
	ApproveVersion(ctx context.Context, d VersionDecision) (self bool, err error)
	RejectVersion(ctx context.Context, d VersionDecision) error
	// DeleteFile deletes every version and the draft. draftRevision is the
	// draft the person was allowed to open (0: none), as for MoveFile.
	DeleteFile(ctx context.Context, tenantID, fileID shared.ID, draftRevision int) error

	// SourceReaders lists the organization's active AI agents.
	SourceReaders(ctx context.Context, tenantID, sourceID shared.ID) ([]Reader, error)
	// SearchWithDrafts is Search with drafts in place of their files'
	// versions in use.
	SearchWithDrafts(ctx context.Context, r Retriever, query string, limit int, drafts []DraftPassages) ([]Hit, error)
}

// CleanText is the text as a file keeps it: valid UTF-8, Windows line ends
// unified, and nothing a reader of the page would not see (control and format
// characters), so an approver reads what a model reads.
func CleanText(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\t':
			return r
		case unicode.IsControl(r), r == '\u2028', r == '\u2029', unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// Join rebuilds a readable text from chunks: the headings of each section's
// path, then its body.
func Join(chunks []Chunk) string {
	var b strings.Builder
	var last []string
	for _, c := range chunks {
		var path []string
		if c.Title != "" {
			path = strings.Split(c.Title, " > ")
		}
		same := 0
		for same < len(path) && same < len(last) && path[same] == last[same] {
			same++
		}
		for i := same; i < len(path); i++ {
			if path[i] == "" {
				continue
			}
			if b.Len() > 0 {
				b.WriteString("\n\n")
			}
			b.WriteString(strings.Repeat("#", min(i+1, 6)) + " " + path[i])
		}
		last = path
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(c.Body)
	}
	return b.String()
}
