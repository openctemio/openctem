package jira

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// talkingSite keeps the comments that are posted on it, as the connection's
// account, and gives each an id.
type talkingSite struct {
	*fakeSite
	// before runs when the comment is there and its answer is not yet.
	before func(WebhookComment)
	answer error // instead of the id, after the comment is stored
	refuse error // nothing is stored
}

func (c *talkingSite) say(key, author, body string) WebhookComment {
	is := c.byKey(key)
	c.seq++
	at := c.now.Format("2006-01-02T15:04:05.000-0700")
	// Jira returns the text with its own line breaks.
	raw, _ := json.Marshal(strings.ReplaceAll(body, "\n", "\r\n"))
	m := WebhookComment{ID: "c" + is.id + "-" + string(rune('a'+len(is.comments))), Author: WebhookUser{AccountID: author, DisplayName: author},
		Body: raw, Created: at, Updated: at}
	is.comments = append(is.comments, m)
	is.updated, is.visibleAt = c.now, c.now
	return m
}

func (c *talkingSite) AddComment(ctx context.Context, key, body string) (string, error) {
	if c.refuse != nil {
		return "", c.refuse
	}
	_, _ = c.fakeSite.AddComment(ctx, key, body)
	m := c.say(key, c.account, body)
	if c.before != nil {
		c.before(m)
	}
	if c.answer != nil {
		return "", c.answer
	}
	return m.ID, nil
}

func (c *talkingSite) TransitionToStatus(ctx context.Context, key, target, comment string) error {
	if err := c.fakeSite.TransitionToStatus(ctx, key, target, comment); err != nil {
		return err
	}
	c.say(key, c.account, comment)
	return nil
}

type talkFixture struct {
	*changesFixture
	site *talkingSite
}

// newTalkFixture is the ticket SEC-7 with comment import and our comments on.
func newTalkFixture(t *testing.T) *talkFixture {
	t.Helper()
	f := &talkFixture{changesFixture: newChangesFixture(t)}
	f.site = &talkingSite{fakeSite: f.changesFixture.site}
	f.s.jiraClient = f.site
	f.s.SetProfileSource(&commentsProfiles{on: true})
	f.after(time.Minute)
	return f
}

const checkText = "Fixed: \"Outdated TLS\" is no longer detected\n\nObserved by OpenCTEM (retest) at 2026-12-22T09:01:00Z."

func (f *talkFixture) post(body string) error {
	f.t.Helper()
	return f.s.postComment(context.Background(), f.site, f.tenant, f.intg, "SEC-7", jiraCommentBody(body))
}

func (f *talkFixture) message(event string, c WebhookComment) {
	f.t.Helper()
	p := WebhookPayload{WebhookEvent: event, Timestamp: f.site.now.UnixMilli(), Issue: WebhookIssue{ID: "10007", Key: "SEC-7"}, Comment: &c}
	if err := f.s.HandleDelivery(context.Background(), f.tenant, f.intg, p); err != nil {
		f.t.Fatal(err)
	}
}

// copied are the texts in the finding's timeline that came from Jira.
func (f *talkFixture) copied() []string {
	out := []string{}
	for _, e := range f.hist.entries {
		if e.Activity.ActivityType() == vulnerability.ActivityTrackerComment {
			text, _ := e.Activity.Changes()["content"].(string)
			out = append(out, text)
		}
	}
	return out
}

func (f *talkFixture) wantCopied(n int, what string) {
	f.t.Helper()
	if got := f.copied(); len(got) != n {
		f.t.Fatalf("%s: %d copied comments, want %d: %q", what, len(got), n, got)
	}
}

func TestOwnComment_DoesNotComeBack(t *testing.T) {
	f := newTalkFixture(t)
	if err := f.post(checkText); err != nil {
		t.Fatal(err)
	}
	ours := f.issue.comments[0]
	f.message("comment_created", ours)
	f.message("comment_created", ours)
	f.wantCopied(0, "by webhook")
	f.after(time.Minute)
	f.round()
	f.wantCopied(0, "by reading")
	if len(f.site.comRead) == 0 {
		t.Fatal("the comments were not read")
	}
	// No loop the other way: what comes in posts nothing.
	f.site.say("SEC-7", personAccount, "Patched on Tuesday.")
	f.after(time.Minute)
	f.round()
	f.wantCopied(1, "a person's comment")
	if len(f.site.comments) != 1 {
		t.Fatalf("comments sent = %q, want the one check result", f.site.comments)
	}
}

// Jira may tell about a comment before it has answered us.
func TestOwnComment_MessageOvertakesTheAnswer(t *testing.T) {
	f := newTalkFixture(t)
	f.site.before = func(c WebhookComment) { f.message("comment_created", c) }
	if err := f.post(checkText); err != nil {
		t.Fatal(err)
	}
	f.message("comment_created", f.issue.comments[0])
	f.wantCopied(0, "overtaken")
}

func TestOwnComment_AnswerLostOrRefused(t *testing.T) {
	t.Run("lost", func(t *testing.T) {
		f := newTalkFixture(t)
		f.site.answer = errors.New("connection reset")
		if err := f.post(checkText); err == nil {
			t.Fatal("a lost answer is an error")
		}
		f.message("comment_created", f.issue.comments[0])
		f.wantCopied(0, "lost answer")
	})
	t.Run("refused", func(t *testing.T) {
		f := newTalkFixture(t)
		f.site.refuse = &httpsec.UpstreamStatusError{Provider: "jira", Status: 403}
		if err := f.post(checkText); err == nil {
			t.Fatal("a refusal is an error")
		}
		if len(f.store.said) != 0 {
			t.Fatal("a refused comment stays recorded")
		}
	})
}

// The comment of a move has no id in Jira's answer.
func TestOwnComment_WithAMove(t *testing.T) {
	f := newTalkFixture(t)
	text := `OpenCTEM set this finding to "in_progress".`
	answered := f.s.recordOwnMove(context.Background(), OwnMove{TenantID: f.tenant, IntegrationID: f.intg, IssueKey: "SEC-7", Comment: text})
	answered(f.site.TransitionToStatus(context.Background(), "SEC-7", "In Progress", text))
	ours := f.issue.comments[0]
	f.message("comment_created", ours)
	f.message("comment_created", ours)
	f.wantCopied(0, "with a move")
	// It is used up: the same words again are somebody's.
	f.message("comment_created", f.site.say("SEC-7", botAccount, text))
	f.wantCopied(1, "said again")
}

func TestOwnComment_WhatPeopleWriteIsKept(t *testing.T) {
	f := newTalkFixture(t)
	if err := f.post(checkText); err != nil {
		t.Fatal(err)
	}
	// The same account, another text: a connection may use a person's token.
	f.message("comment_created", f.site.say("SEC-7", botAccount, "Closing this on Friday."))
	f.wantCopied(1, "the same account")
	// Another person who repeats our words.
	f.message("comment_created", f.site.say("SEC-7", personAccount, checkText))
	f.wantCopied(2, "our words by another person")

	// Somebody edits our comment: only what they made of it is new.
	ours := f.issue.comments[0]
	f.message("comment_updated", ours)
	f.wantCopied(2, "an update that changed nothing")
	ours.Body, _ = json.Marshal("Fixed, but the staging host still answers.")
	ours.Updated = f.site.now.Add(time.Minute).Format("2006-01-02T15:04:05.000-0700")
	ours.UpdateAuthor = WebhookUser{AccountID: personAccount, DisplayName: "Dev One"}
	f.message("comment_updated", ours)
	f.wantCopied(3, "an edit")
	last := f.hist.entries[len(f.hist.entries)-1].Activity.Changes()
	if last["author_name"] != "Dev One" || last["edited"] != true {
		t.Fatalf("the edit is shown as %v", last)
	}
}

// Another organization's connection, or another connection, never makes a
// comment ours.
func TestOwnComment_OnlyOnItsOwnConnection(t *testing.T) {
	f := newTalkFixture(t)
	if err := f.post(checkText); err != nil {
		t.Fatal(err)
	}
	c := f.issue.comments[0]
	for _, in := range []inboundRef{
		{tenantID: shared.NewID(), integrationID: f.intg},
		{tenantID: f.tenant, integrationID: shared.NewID()},
	} {
		if m, err := f.s.ownComment(context.Background(), in, "SEC-7", c); err != nil || m.Own {
			t.Fatalf("matched for %+v: %+v %v", in, m, err)
		}
	}
}

func TestCommentHash_IgnoresMarkupOnly(t *testing.T) {
	sent := jiraCommentBody(checkText)
	if sent == checkText {
		t.Fatal("the text has nothing to escape: the test proves nothing")
	}
	if commentHash(sent) != commentHash(strings.ReplaceAll(checkText, "\n", "\r\n")) {
		t.Fatal("the escapes changed the identity of the text")
	}
	if commentHash(checkText) == commentHash(checkText+" Not really.") {
		t.Fatal("an added sentence is another text")
	}
}
