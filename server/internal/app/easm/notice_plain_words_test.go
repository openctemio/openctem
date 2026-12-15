package easm

import (
	"testing"
	"time"

	easmchange "github.com/openctemio/openctem/server/pkg/domain/easmchange"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

func TestDigestMessage_PlainWords(t *testing.T) {
	to := time.Date(2027, 1, 6, 0, 0, 0, 0, time.UTC)
	title, body, _ := digestMessage(map[easmchange.Kind]int{easmchange.KindHostAdded: 1500}, 1500, nil, to.AddDate(0, 0, -7), to)
	if title != "Attack surface: 1,500 changes in the week to 6 Jan 2027" {
		t.Errorf("title %q", title)
	}
	if body != "1,500 new hosts." {
		t.Errorf("body %q", body)
	}
	if p := notifymsg.RawTextProblems(title + " " + body); len(p) != 0 {
		t.Errorf("raw %q", p)
	}
}
