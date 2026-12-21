package ownerconfirm

import (
	"strings"
	"testing"
)

func TestAskNotice(t *testing.T) {
	title, body := AskNotice(OwnerAssets{Names: []string{"a.example.com"}, Total: 1})
	if title != "1 asset waits for you to confirm you own it" {
		t.Errorf("title %q", title)
	}
	if !strings.Contains(body, "a.example.com") || strings.Contains(body, "more") {
		t.Errorf("body %q", body)
	}
	names := []string{"a", "b", "c"}
	title, body = AskNotice(OwnerAssets{Names: names, Total: 13})
	if title != "13 assets wait for you to confirm you own them" {
		t.Errorf("title %q", title)
	}
	if !strings.Contains(body, "a, b, c and 10 more") {
		t.Errorf("body %q", body)
	}
}

func TestReminderAndDisputeNotice(t *testing.T) {
	title, _ := ReminderNotice(OwnerAssets{Names: []string{"a"}, Total: 2})
	if !strings.HasPrefix(title, "Reminder: ") {
		t.Errorf("title %q", title)
	}
	_, body := DisputeNotice("Alex", "shop.example.com")
	if !strings.Contains(body, "Alex says shop.example.com is not theirs") {
		t.Errorf("body %q", body)
	}
}
