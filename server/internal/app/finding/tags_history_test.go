package finding

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/activity"
)

func TestTagsNotIn(t *testing.T) {
	if got := tagsNotIn([]string{"b", "a", "c"}, []string{"a"}); strings.Join(got, ",") != "b,c" {
		t.Fatalf("got %v", got)
	}
	if got := tagsNotIn([]string{"a"}, []string{"a"}); got == nil || len(got) != 0 {
		t.Fatalf("got %#v, want an empty list", got)
	}
}

// Fifty of the longest tags, all replaced, still fit in one history entry.
func TestClipTags_TheEntryIsStored(t *testing.T) {
	var a, b []string
	for i := range 50 {
		a = append(a, fmt.Sprintf("%02d%s", i, strings.Repeat("<", 98)))
		b = append(b, fmt.Sprintf("%02d%s", i, strings.Repeat("ế", 98)))
	}
	left := maxTagsHistoryBytes
	added, removed := clipTags(a, &left), clipTags(b, &left)
	raw, err := json.Marshal(map[string]any{"field": "tags", "added": added, "removed": removed, "added_count": 50, "removed_count": 50})
	if err != nil || len(raw) > activity.MaxChangesSize {
		t.Fatalf("%d bytes, %v", len(raw), err)
	}
	if len(added) == 0 {
		t.Fatal("no tag is named")
	}
}
