package assistant

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Errors.
var (
	// ErrNotFound is a conversation that does not exist or is not the
	// caller's: both answer the same, so an id never confirms another
	// person's conversation.
	ErrNotFound = fmt.Errorf("%w: conversation not found", shared.ErrNotFound)
)

// Bounds of stored text.
const (
	MaxTitleRunes   = 200
	MaxContentRunes = 32000
	// MaxPageRunes bounds what a question was about.
	MaxPageRunes = 4000
	// MaxCitations is how many records an answer may use. All of them are
	// stored: losing access to any one hides the answer.
	MaxCitations = 1000
	// MaxShownCitations is how many of them are listed under the answer.
	MaxShownCitations = 50
	MaxSteps          = 20
	MaxListLimit      = 100
)

// Role is who wrote a message.
type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

// Status is how an answer ended.
type Status string

const (
	StatusComplete Status = "complete"
	StatusPartial  Status = "partial"
	StatusCanceled Status = "canceled"
	StatusFailed   Status = "failed"
)

// Valid reports a known status.
func (s Status) Valid() bool {
	switch s {
	case StatusComplete, StatusPartial, StatusCanceled, StatusFailed:
		return true
	}
	return false
}

// Citation is a record an answer used: its type (finding, asset, campaign,
// vulnerability, help, ...) and id, or a query (a tool and its filter) for a
// count or a list. Only references are stored, never the record's content.
type Citation struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
	// Row: the answer lists the record, with Why as the model's one line on it.
	Row bool   `json:"row,omitempty"`
	Why string `json:"why,omitempty"`
	// Tool and Args describe a query citation.
	Tool string            `json:"tool,omitempty"`
	Args map[string]string `json:"args,omitempty"`
}

// Step is one tool call made for an answer: its name, the id-only argument
// summary the audit log keeps, and the error code of a refused call.
type Step struct {
	Tool  string         `json:"tool"`
	Args  map[string]any `json:"args,omitempty"`
	Error string         `json:"error,omitempty"`
	// Needs is the permission the person lacked (error permission_denied).
	Needs string `json:"needs,omitempty"`
	// Part: the call returned only part of what matches (a page, or cut).
	Part bool `json:"part,omitempty"`
	// Read of Total rows, when the tool said how many match; Capped: at least
	// Total match. Pages of one list count together, on its first step.
	Read   int  `json:"read,omitempty"`
	Total  int  `json:"total,omitempty"`
	Capped bool `json:"capped,omitempty"`
	// Cut: the result was too long to be used whole.
	Cut bool `json:"cut,omitempty"`
	// Empty: nothing matched. List is the console list with the same filter.
	Empty bool   `json:"empty,omitempty"`
	List  string `json:"list,omitempty"`
	// LeftOut: the lists' default left findings out of the result.
	LeftOut bool `json:"left_out,omitempty"`
}

// Conversation is one person's conversation.
type Conversation struct {
	ID        shared.ID
	TenantID  shared.ID
	UserID    shared.ID
	Title     string
	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresAt time.Time
}

// Message is a question or an AI answer.
type Message struct {
	ID             shared.ID
	ConversationID shared.ID
	TenantID       shared.ID
	UserID         shared.ID
	Role           Role
	Content        string
	// Page is what a question was about: a record's type and id, or the filter of
	// a list ("" = nothing). Never a title or typed text.
	Page             string
	Citations        []Citation
	Steps            []Step
	Status           Status
	UncheckedNumbers bool
	Provider         string
	Model            string
	// DataClass is the most sensitive class of data the answer could be written
	// from. Empty: a question, or an answer from before it was kept, which counts
	// as the highest.
	DataClass        aidom.DataClass
	PromptTokens     int
	CompletionTokens int
	// SentPrompt is the masked text sent to the model, kept only when the
	// organization turned "keep full prompts" on.
	SentPrompt *string
	CreatedAt  time.Time
}

// CleanTitle makes a conversation title from a question: one line, at most
// MaxTitleRunes.
func CleanTitle(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= MaxTitleRunes {
		return s
	}
	r := []rune(s)
	return string(r[:MaxTitleRunes-1]) + "…"
}

// Validate checks a message before it is stored.
func (m *Message) Validate() error {
	if m.Role != RoleUser && m.Role != RoleAssistant {
		return fmt.Errorf("%w: unknown message role", shared.ErrValidation)
	}
	if !m.Status.Valid() {
		return fmt.Errorf("%w: unknown answer status", shared.ErrValidation)
	}
	switch m.DataClass {
	case "", aidom.DataClassPublic, aidom.DataClassInternal, aidom.DataClassRestricted:
	default:
		return fmt.Errorf("%w: unknown data class of an answer", shared.ErrValidation)
	}
	if utf8.RuneCountInString(m.Content) > MaxContentRunes {
		return fmt.Errorf("%w: the message is longer than %d characters", shared.ErrValidation, MaxContentRunes)
	}
	if utf8.RuneCountInString(m.Page) > MaxPageRunes {
		return fmt.Errorf("%w: the page's filter is too long", shared.ErrValidation)
	}
	if len(m.Citations) > MaxCitations || len(m.Steps) > MaxSteps {
		return fmt.Errorf("%w: too many citations or steps", shared.ErrValidation)
	}
	return nil
}

// Page is one page of a person's conversations, newest first.
type Page struct {
	Items []*Conversation
	// Next is the cursor of the next page ("" = last page).
	Next string
}

// Repository stores conversations. Every method takes the tenant and the
// person: a conversation is only ever read, changed or deleted by its owner.
type Repository interface {
	CreateConversation(ctx context.Context, c *Conversation) error
	// GetConversation returns ErrNotFound for an absent conversation and for
	// another person's.
	GetConversation(ctx context.Context, tenantID, userID, id shared.ID) (*Conversation, error)
	// ListConversations pages the person's conversations, newest first.
	ListConversations(ctx context.Context, tenantID, userID shared.ID, cursor string, limit int) (Page, error)
	// AppendMessage stores m and moves the conversation's updated_at and
	// expires_at forward, in one transaction. ErrNotFound when the
	// conversation is not the person's.
	AppendMessage(ctx context.Context, m *Message, expiresAt time.Time) error
	// ListMessages returns the conversation's messages, oldest first, at most
	// limit (the newest ones when there are more).
	ListMessages(ctx context.Context, tenantID, userID, conversationID shared.ID, limit int) ([]*Message, error)
	// DeleteConversation deletes one conversation (ErrNotFound when it is
	// not the person's).
	DeleteConversation(ctx context.Context, tenantID, userID, id shared.ID) error
	// DeleteAllConversations deletes every conversation of the person in the
	// tenant and returns how many.
	DeleteAllConversations(ctx context.Context, tenantID, userID shared.ID) (int64, error)
	// DeleteExpired deletes at most batch conversations expired before now
	// (any tenant: the retention sweep) and returns how many.
	DeleteExpired(ctx context.Context, now time.Time, batch int) (int64, error)
}
