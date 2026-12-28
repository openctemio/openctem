package jira

// Tracker history on the finding timeline: the comments and status changes of
// a linked Jira issue are copied into the timeline of the issue's findings,
// so the history survives when Jira is no longer used
// (docs/architecture/ticketing-integration.md, "Tracker history").
//
// - A comment is copied only when the published mapping profile of the
//   issue's project turns on "Import Jira comments to the timeline"
//   (Spec.CommentsIn), and only when it is public in Jira: a comment
//   restricted to a role or group, or an internal service-desk note, is
//   never copied (finding viewers are not that audience). Its text is masked (secrets, e-mail addresses) before
//   it is stored and it is marked as coming from Jira. It never changes the
//   finding.
// - A comment the platform posted itself is not copied (own_comments.go).
// - A status change of the issue is always recorded (it is history, not a
//   decision); moving the finding stays with the inbound status rules.
// - Each entry is stored once per finding, keyed by the tracker's own id, so
//   a redelivered webhook adds nothing twice.
// - Only findings linked to the issue on the delivering integration of the
//   delivering tenant receive the entry.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Kinds of tracker history entries (tracker_history_imports.kind).
const (
	TrackerHistoryComment = "comment"
	TrackerHistoryStatus  = "status"
)

// MaxTrackerCommentRunes caps a copied comment (the timeline's limit for a
// comment's text).
const MaxTrackerCommentRunes = 10000

// trackerProvider names the tracker on the timeline entries.
const trackerProvider = "jira"

// WebhookComment is the comment block of a comment_created /
// comment_updated delivery. Body is wiki text (REST v2) or an Atlassian
// document (REST v3).
type WebhookComment struct {
	ID      string          `json:"id"`
	Author  WebhookUser     `json:"author"`
	Body    json.RawMessage `json:"body"`
	Created string          `json:"created"`
	Updated string          `json:"updated"`
	// UpdateAuthor made the latest edit.
	UpdateAuthor WebhookUser `json:"updateAuthor"`
	// Visibility is set when the comment is restricted to a role or group.
	Visibility *WebhookCommentVisibility `json:"visibility,omitempty"`
	// JSDPublic is false on an internal service-desk note.
	JSDPublic *bool `json:"jsdPublic,omitempty"`
}

// WebhookCommentVisibility is a comment's restriction (type role or group).
type WebhookCommentVisibility struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// restricted reports whether the comment is not public in Jira.
func (c WebhookComment) restricted() bool {
	return c.Visibility != nil || (c.JSDPublic != nil && !*c.JSDPublic)
}

// TrackerHistoryEntry is one tracker entry to copy into one finding's
// timeline.
type TrackerHistoryEntry struct {
	TenantID      shared.ID
	FindingID     shared.ID
	IntegrationID shared.ID
	Kind          string // TrackerHistoryComment or TrackerHistoryStatus
	// ExternalID is the tracker's key for the entry: unique per issue.
	ExternalID string
	IssueKey   string
	Activity   *vulnerability.FindingActivity
	// ReplaceNewer: an entry already stored under the key is replaced when
	// SourceUpdatedAt is later than the stored one (the latest edit of a
	// comment keeps one timeline entry, updated in place).
	ReplaceNewer    bool
	SourceUpdatedAt *time.Time
}

// TrackerHistoryStore writes tracker history. Import writes the entry's
// timeline activity and its key in one transaction, unless the same entry
// was already imported into that finding (or, with ReplaceNewer, replaces
// the stored entry's content when the new one is newer); it reports whether
// it wrote.
type TrackerHistoryStore interface {
	Import(ctx context.Context, e TrackerHistoryEntry) (bool, error)
}

// SetTrackerHistoryStore wires tracker history (nil: off).
func (s *SyncService) SetTrackerHistoryStore(st TrackerHistoryStore) { s.history = st }

// CommentsInSource is implemented by a profile source that knows whether
// the published profile of a project imports tracker comments.
type CommentsInSource interface {
	CommentsIn(ctx context.Context, tenantID, integrationID shared.ID, kind ticketmap.ObjectKind, projectKey, issueTypeID string) (bool, error)
}

// TrackerHistoryResult counts what one delivery or import wrote.
type TrackerHistoryResult struct {
	Comments int `json:"comments"`
	Statuses int `json:"statuses"`
	Skipped  int `json:"skipped"`
}

// RecordTrackerHistory copies the delivery's comment or status change into
// the timeline of the issue's findings on the delivering integration.
// A delivery that carries neither does nothing.
func (s *SyncService) RecordTrackerHistory(ctx context.Context, tenantID, integrationID shared.ID, payload WebhookPayload) (TrackerHistoryResult, error) {
	var res TrackerHistoryResult
	if s.history == nil || s.links == nil || integrationID.IsZero() {
		return res, nil
	}
	status, hasStatus := statusChangeOf(payload)
	comment := payload.Comment
	isComment := comment != nil && strings.HasPrefix(payload.WebhookEvent, "comment_") && payload.WebhookEvent != "comment_deleted"
	if !hasStatus && !isComment {
		return res, nil
	}
	in := inboundRef{tenantID: tenantID, integrationID: integrationID}
	key := strings.ToUpper(strings.TrimSpace(payload.Issue.Key))
	links, err := s.issueLinks(ctx, in, payload.Issue.ID, key)
	if err != nil {
		return res, err
	}
	findings := findingLinksOf(links)
	if len(findings) == 0 {
		return res, nil
	}
	if isComment {
		on, err := s.commentsInFor(ctx, in, payload)
		if err != nil {
			return res, err
		}
		if on {
			n, skipped, err := s.importComment(ctx, in, key, findings, *comment, payload.WebhookEvent == "comment_updated", vulnerability.SourceWebhook)
			res.Comments += n
			res.Skipped += skipped
			if err != nil {
				return res, err
			}
		}
	}
	if hasStatus {
		n, skipped, err := s.importStatus(ctx, in, key, findings, status, payload, vulnerability.SourceWebhook)
		res.Statuses += n
		res.Skipped += skipped
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// findingLinksOf lists the findings linked to the issue (finding links
// only: a task's own issue speaks for the task, not for each finding).
func findingLinksOf(links []*ticketlink.Link) []shared.ID {
	out := make([]shared.ID, 0, len(links))
	seen := map[shared.ID]bool{}
	for _, l := range links {
		if l.FindingID == nil || seen[*l.FindingID] || l.State != ticketlink.StateActive {
			continue
		}
		seen[*l.FindingID] = true
		out = append(out, *l.FindingID)
	}
	return out
}

// commentsInFor reports whether the published finding profile of the
// issue's project imports comments. No profile, or a source that cannot
// tell: off.
func (s *SyncService) commentsInFor(ctx context.Context, in inboundRef, payload WebhookPayload) (bool, error) {
	src, ok := s.profiles.(CommentsInSource)
	if !ok || src == nil {
		return false, nil
	}
	on, err := src.CommentsIn(ctx, in.tenantID, in.integrationID, ticketmap.ObjectFinding,
		ticketlink.ProjectOf(payload.Issue.Key), payloadIssueTypeID(payload))
	if err != nil {
		return false, fmt.Errorf("read the profile's comment import setting: %w", err)
	}
	return on, nil
}

// trackerStatusChange is the status move of one delivery.
type trackerStatusChange struct {
	ID   string
	From string
	To   string
}

func statusChangeOf(payload WebhookPayload) (trackerStatusChange, bool) {
	if payload.Changelog == nil {
		return trackerStatusChange{}, false
	}
	for _, item := range payload.Changelog.Items {
		if strings.EqualFold(item.Field, "status") && item.ToString != "" {
			return trackerStatusChange{ID: payload.Changelog.ID, From: item.FromString, To: item.ToString}, true
		}
	}
	return trackerStatusChange{}, false
}

// importComment copies one comment into each finding's timeline.
func (s *SyncService) importComment(ctx context.Context, in inboundRef, key string, findings []shared.ID, c WebhookComment, edited bool, source vulnerability.ActivitySource) (int, int, error) {
	id := safetext.SingleLine(c.ID, 64)
	if id == "" || c.restricted() {
		return 0, 1, nil
	}
	body := MaskTrackerText(commentText(c.Body))
	if strings.TrimSpace(body) == "" {
		return 0, 1, nil
	}
	own, err := s.ownComment(ctx, in, key, c)
	if err != nil {
		return 0, 0, fmt.Errorf("compare with our own comments: %w", err)
	}
	if own.Own {
		// The timeline has what we posted. What somebody made of it in
		// the tracker is their text.
		if !edited || own.SameText {
			return 0, 1, nil
		}
		if c.UpdateAuthor.ID() != "" {
			c.Author = c.UpdateAuthor
		}
	}
	// The comment as created is one entry; every later edit shares one
	// "edited" entry that shows the latest text (a newer edit replaces it).
	externalID := "c:" + id
	var updatedAt *time.Time
	if edited {
		externalID += "@edit"
		if t, err := parseJiraTime(c.Updated); err == nil {
			updatedAt = &t
		}
	}
	posted := c.Created
	if edited && c.Updated != "" {
		posted = c.Updated
	}
	author := safetext.MaskEmails(ticketlink.SanitizeExternalName(c.Author.DisplayName))
	if author == "" {
		author = safetext.MaskEmails(ticketlink.SanitizeExternalName(c.Author.ID()))
	}
	changes := map[string]any{
		"content":             body,
		"provider":            trackerProvider,
		"issue_key":           key,
		"external_comment_id": id,
		"author_name":         author,
		"posted_at":           safetext.SingleLine(posted, 40),
		"edited":              edited,
	}
	return s.writeHistory(ctx, in, key, findings, historyWrite{
		kind: TrackerHistoryComment, externalID: externalID, typ: vulnerability.ActivityTrackerComment,
		changes: changes, source: source, replaceNewer: edited, updatedAt: updatedAt,
	})
}

// parseJiraTime reads a Jira timestamp (2006-01-02T15:04:05.000-0700).
func parseJiraTime(v string) (time.Time, error) {
	for _, layout := range []string{"2006-01-02T15:04:05.000-0700", time.RFC3339Nano} {
		if t, err := time.Parse(layout, strings.TrimSpace(v)); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized time %q", safetext.SingleLine(v, 40))
}

// importStatus records one status move of the issue on each finding.
func (s *SyncService) importStatus(ctx context.Context, in inboundRef, key string, findings []shared.ID, st trackerStatusChange, payload WebhookPayload, source vulnerability.ActivitySource) (int, int, error) {
	externalID := "s:" + safetext.SingleLine(st.ID, 64)
	if st.ID == "" {
		// No changelog id: the delivery itself identifies the move.
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%s", key, payload.Timestamp, st.From, st.To)))
		externalID = "s:h" + hex.EncodeToString(sum[:12])
	}
	actor := safetext.MaskEmails(ticketlink.SanitizeExternalName(payload.User.DisplayName))
	if actor == "" {
		actor = safetext.MaskEmails(ticketlink.SanitizeExternalName(payload.User.ID()))
	}
	changedAt := ""
	if payload.Timestamp > 0 {
		changedAt = time.UnixMilli(payload.Timestamp).UTC().Format(time.RFC3339)
	}
	changes := map[string]any{
		"from_status":  safetext.SingleLine(st.From, 128),
		"to_status":    safetext.SingleLine(st.To, 128),
		"provider":     trackerProvider,
		"issue_key":    key,
		"tracker_user": actor,
		"changed_at":   changedAt,
	}
	if o := payload.Outcome; o != nil {
		changes["own_move"] = o.Own
		if o.Later != nil {
			changes["not_applied"] = "later_move"
			changes["later_status"] = safetext.SingleLine(o.Later.To, 128)
			changes["later_user"] = safetext.MaskEmails(ticketlink.SanitizeExternalName(o.Later.By))
			changes["later_own_move"] = o.Later.Own
			changes["later_at"] = o.Later.At.UTC().Format(time.RFC3339)
		}
	}
	return s.writeHistory(ctx, in, key, findings, historyWrite{
		kind: TrackerHistoryStatus, externalID: externalID, typ: vulnerability.ActivityTrackerStatusChanged,
		changes: changes, source: source,
	})
}

// historyWrite is one tracker entry to write on each linked finding.
type historyWrite struct {
	kind, externalID string
	typ              vulnerability.ActivityType
	changes          map[string]any
	source           vulnerability.ActivitySource
	replaceNewer     bool
	updatedAt        *time.Time
}

func (s *SyncService) writeHistory(ctx context.Context, in inboundRef, key string, findings []shared.ID, w historyWrite) (int, int, error) {
	written, skipped := 0, 0
	kind := w.kind
	for _, fid := range findings {
		act, err := vulnerability.NewFindingActivity(in.tenantID, fid, w.typ, nil, vulnerability.ActorTypeIntegration,
			w.changes, w.source, map[string]any{"integration": trackerProvider, "ticket": key})
		if err != nil {
			return written, skipped, err
		}
		ok, err := s.history.Import(ctx, TrackerHistoryEntry{
			TenantID: in.tenantID, FindingID: fid, IntegrationID: in.integrationID,
			Kind: kind, ExternalID: w.externalID, IssueKey: key, Activity: act,
			ReplaceNewer: w.replaceNewer, SourceUpdatedAt: w.updatedAt,
		})
		if err != nil {
			s.logger.Warn("jira: tracker history not recorded",
				"issue_key", logger.SanitizeValue(key), "kind", kind, "error", err)
			return written, skipped, fmt.Errorf("record tracker history: %w", err)
		}
		if ok {
			written++
		} else {
			skipped++
		}
	}
	return written, skipped, nil
}

// MaskTrackerText masks secrets and e-mail addresses in text copied from a
// tracker and caps its length. Shared by every path that stores tracker text.
func MaskTrackerText(text string) string {
	out := safetext.MaskEmails(safetext.RedactSecrets(text))
	r := []rune(out)
	if len(r) > MaxTrackerCommentRunes {
		out = string(r[:MaxTrackerCommentRunes]) + "…"
	}
	return out
}

// commentText is the plain text of a comment body: wiki text as is, an
// Atlassian document flattened to its text (paragraphs on their own lines).
func commentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var doc adfNode
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	var b strings.Builder
	doc.write(&b, 0)
	return strings.TrimSpace(b.String())
}

// adfNode is the part of an Atlassian document node the text needs.
type adfNode struct {
	Type    string    `json:"type"`
	Text    string    `json:"text"`
	Content []adfNode `json:"content"`
	Attrs   struct {
		Text string `json:"text"` // mention
		URL  string `json:"url"`  // inline card
	} `json:"attrs"`
}

// maxADFDepth bounds the walk of a hostile, deeply nested document.
const maxADFDepth = 32

func (n adfNode) write(b *strings.Builder, depth int) {
	if depth > maxADFDepth {
		return
	}
	switch n.Type {
	case "text":
		b.WriteString(n.Text)
	case "mention":
		b.WriteString(n.Attrs.Text)
	case "inlineCard":
		b.WriteString(n.Attrs.URL)
	case "hardBreak":
		b.WriteString("\n")
	}
	for _, c := range n.Content {
		c.write(b, depth+1)
	}
	switch n.Type {
	case "paragraph", "heading", "listItem", "codeBlock", "blockquote", "rule":
		b.WriteString("\n")
	}
}
