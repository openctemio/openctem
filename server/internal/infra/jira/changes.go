package jira

// The requests of reading changes (docs/specs/jira-changes-without-webhook.md):
// who we are, the site's clock, what changed, and the history of the linked
// tickets. Jira Data Center has no bulk addresses; its tickets are read one
// by one.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
)

var _ appjira.ChangeClient = clientAdapter{}

// maxHistoryPages bounds the history pages of one request's tickets.
const maxHistoryPages = 50

// Issue fields read with a ticket.
const (
	fieldStatus     = "status"
	fieldResolution = "resolution"
	fieldIssueType  = "issuetype"
	// bodyFields names the fields in a request.
	bodyFields = "fields"
)

// historyFields are the fields whose history is read.
var historyFields = []string{fieldStatus, fieldResolution, "assignee"} //nolint:gochecknoglobals // constant

// jiraTime reads Jira's times: text, or a number of seconds or milliseconds
// (the bulk history answers with a number).
type jiraTime struct{ time.Time }

func (t *jiraTime) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] != '"' {
		n, err := strconv.ParseInt(string(b), 10, 64)
		if err != nil {
			return errors.New("unrecognized time")
		}
		if n > math.MaxInt32*10 { // milliseconds
			t.Time = time.UnixMilli(n).UTC()
		} else {
			t.Time = time.Unix(n, 0).UTC()
		}
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("unrecognized time")
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000-0700", time.RFC3339Nano} {
		if at, err := time.Parse(layout, s); err == nil {
			t.Time = at.UTC()
			return nil
		}
	}
	return errors.New("unrecognized time")
}

type changeHistory struct {
	ID      string               `json:"id"`
	Author  appjira.WebhookUser  `json:"author"`
	Created jiraTime             `json:"created"`
	Items   []appjira.ChangeItem `json:"items"`
}

type changeIssue struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Status struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Category struct {
				Key string `json:"key"`
			} `json:"statusCategory"`
		} `json:"status"`
		Type struct {
			ID string `json:"id"`
		} `json:"issuetype"`
		Resolution *struct {
			Name string `json:"name"`
		} `json:"resolution"`
	} `json:"fields"`
	Changelog struct {
		Total     int             `json:"total"`
		Histories []changeHistory `json:"histories"`
	} `json:"changelog"`
}

func (i changeIssue) history() appjira.IssueHistory {
	h := appjira.IssueHistory{ID: i.ID, Key: i.Key, TypeID: i.Fields.Type.ID,
		Status: ticketmap.WorkflowStatus{ID: i.Fields.Status.ID, Name: i.Fields.Status.Name, Category: i.Fields.Status.Category.Key}}
	if i.Fields.Resolution != nil {
		h.Resolution = i.Fields.Resolution.Name
	}
	return h
}

func appendHistories(to []appjira.HistoryEntry, from []changeHistory) []appjira.HistoryEntry {
	for _, c := range from {
		to = append(to, appjira.HistoryEntry{ID: c.ID, At: c.Created.Time, Author: c.Author, Items: c.Items})
	}
	return to
}

// Myself is the account of the credentials; 401 when Jira refuses them.
func (c *Client) Myself(ctx context.Context) (string, error) {
	var u appjira.WebhookUser
	if err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/myself", nil, &u); err != nil {
		return "", err
	}
	return u.ID(), nil
}

// ServerTime is the site's clock.
func (c *Client) ServerTime(ctx context.Context) (time.Time, error) {
	var out struct {
		ServerTime jiraTime `json:"serverTime"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/serverInfo", nil, &out); err != nil {
		return time.Time{}, err
	}
	if out.ServerTime.IsZero() {
		return time.Time{}, errors.New("jira told no server time")
	}
	return out.ServerTime.Time, nil
}

// changedJQL finds tickets of the projects updated in the last minutes. The
// time is relative: a date would be read in the account's time zone.
func changedJQL(projects []string, minutes int) (string, error) {
	quoted := make([]string, 0, len(projects))
	for _, p := range projects {
		if !projectKeyRe.MatchString(p) {
			return "", fmt.Errorf("invalid project key")
		}
		quoted = append(quoted, `"`+p+`"`)
	}
	return fmt.Sprintf(`project in (%s) AND updated >= "-%dm" ORDER BY updated ASC, key ASC`, strings.Join(quoted, ", "), minutes), nil
}

// ChangedIssues lists the id, key and update time of changed tickets, oldest
// change first.
func (c *Client) ChangedIssues(ctx context.Context, projects []string, minutes, max int) ([]appjira.ChangedIssue, error) {
	jql, err := changedJQL(projects, minutes)
	if err != nil || len(projects) == 0 {
		return nil, err
	}
	hits, err := c.searchIssues(ctx, jql, []string{"updated"}, nil, max)
	if err != nil {
		return nil, err
	}
	out := make([]appjira.ChangedIssue, 0, len(hits))
	for _, h := range hits {
		if h.Fields.Updated.IsZero() {
			return nil, errors.New("jira told no update time")
		}
		out = append(out, appjira.ChangedIssue{ID: h.ID, Key: h.Key, Updated: h.Fields.Updated.Time})
	}
	return out, nil
}

// IssueHistories reads tickets with their history, oldest entry first. A
// ticket that cannot be seen is left out.
func (c *Client) IssueHistories(ctx context.Context, ids []string) ([]appjira.IssueHistory, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if c.searchMode.Load() == searchModeClassic {
		return c.historiesOneByOne(ctx, ids)
	}
	out, err := c.historiesBulk(ctx, ids)
	if st := upstreamStatus(err); st == http.StatusNotFound || st == http.StatusMethodNotAllowed {
		return c.historiesOneByOne(ctx, ids)
	}
	return out, err
}

func (c *Client) historiesBulk(ctx context.Context, ids []string) ([]appjira.IssueHistory, error) {
	// The tickets first: a history entry made in between is then newer than
	// the ticket's fields, never the other way round.
	var tickets struct {
		Issues []changeIssue `json:"issues"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/rest/api/2/issue/bulkfetch", map[string]any{
		"issueIdsOrKeys": ids, bodyFields: []string{fieldStatus, fieldIssueType, fieldResolution},
	}, &tickets); err != nil {
		return nil, err
	}
	entries := make(map[string][]appjira.HistoryEntry, len(ids))
	token := ""
	for page := 0; ; page++ {
		if page == maxHistoryPages {
			return nil, errors.New("jira: the tickets' history is too long")
		}
		body := map[string]any{"issueIdsOrKeys": ids, "fieldIds": historyFields, "maxResults": 1000}
		if token != "" {
			body["nextPageToken"] = token
		}
		var out struct {
			Logs []struct {
				IssueID   string          `json:"issueId"`
				Histories []changeHistory `json:"changeHistories"`
			} `json:"issueChangeLogs"`
			Next string `json:"nextPageToken"`
		}
		if err := c.doJSON(ctx, http.MethodPost, "/rest/api/2/changelog/bulkfetch", body, &out); err != nil {
			return nil, err
		}
		for _, l := range out.Logs {
			entries[l.IssueID] = appendHistories(entries[l.IssueID], l.Histories)
		}
		if out.Next == "" || out.Next == token {
			break
		}
		token = out.Next
	}
	res := make([]appjira.IssueHistory, 0, len(tickets.Issues))
	for _, t := range tickets.Issues {
		h := t.history()
		h.Entries = entries[t.ID]
		res = append(res, h)
	}
	return res, nil
}

func (c *Client) historiesOneByOne(ctx context.Context, ids []string) ([]appjira.IssueHistory, error) {
	res := make([]appjira.IssueHistory, 0, len(ids))
	for _, id := range ids {
		var t changeIssue
		err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(id)+"?fields=status,issuetype,resolution&expand=changelog", nil, &t)
		if st := upstreamStatus(err); st == http.StatusNotFound {
			continue
		}
		if err != nil {
			return nil, err
		}
		h := t.history()
		h.Entries = appendHistories(nil, t.Changelog.Histories)
		slices.SortStableFunc(h.Entries, func(a, b appjira.HistoryEntry) int { return a.At.Compare(b.At) })
		res = append(res, h)
	}
	return res, nil
}

// StatusCategories maps every status id of the site to its category key.
func (c *Client) StatusCategories(ctx context.Context) (map[string]string, error) {
	var out []struct {
		ID       string `json:"id"`
		Category struct {
			Key string `json:"key"`
		} `json:"statusCategory"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/status", nil, &out); err != nil {
		return nil, err
	}
	m := make(map[string]string, len(out))
	for _, s := range out {
		m[s.ID] = s.Category.Key
	}
	return m, nil
}

// IssueComments lists a ticket's newest comments, at most max.
func (c *Client) IssueComments(ctx context.Context, issueID string, max int) ([]appjira.WebhookComment, error) {
	var out struct {
		Comments []appjira.WebhookComment `json:"comments"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(issueID)+"/comment?orderBy=-created&maxResults="+strconv.Itoa(max), nil, &out)
	if upstreamStatus(err) == http.StatusNotFound {
		return nil, nil // deleted meanwhile
	}
	return out.Comments, err
}

func (a clientAdapter) OwnAccount(ctx context.Context) (string, error) {
	id, err := a.c.Myself(ctx)
	return id, mapUpstream(err)
}

func (a clientAdapter) ServerTime(ctx context.Context) (time.Time, error) {
	at, err := a.c.ServerTime(ctx)
	return at, mapUpstream(err)
}

func (a clientAdapter) ChangedIssues(ctx context.Context, projects []string, minutes, max int) ([]appjira.ChangedIssue, error) {
	out, err := a.c.ChangedIssues(ctx, projects, minutes, max)
	return out, mapUpstream(err)
}

func (a clientAdapter) IssueHistories(ctx context.Context, ids []string) ([]appjira.IssueHistory, error) {
	out, err := a.c.IssueHistories(ctx, ids)
	return out, mapUpstream(err)
}

func (a clientAdapter) StatusCategories(ctx context.Context) (map[string]string, error) {
	out, err := a.c.StatusCategories(ctx)
	return out, mapUpstream(err)
}

func (a clientAdapter) IssueComments(ctx context.Context, issueID string, max int) ([]appjira.WebhookComment, error) {
	out, err := a.c.IssueComments(ctx, issueID, max)
	return out, mapUpstream(err)
}
