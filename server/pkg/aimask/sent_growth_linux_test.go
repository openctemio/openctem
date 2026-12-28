package aimask

import (
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// The time grows with the length of the answer and not faster: one long text takes
// about as long as the same characters in 32 short ones. A search that grows with
// the square of the text takes up to 32 times as long.
//
// What is measured is the processor time of this thread, both in turn, so it does
// not matter how fast or how busy the machine is. Few values: many would hide a
// step that depends on the text alone.
//
// A step that grows with the square of the text is seen from the size at which it
// takes about three and a half times as long as all the rest of the search does for
// 96,000 characters. A smaller one is not.
func TestUnmask_SentLongAnswer(t *testing.T) {
	const short, pieces, most, tries = 3000, 32, 4.0, 3
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	u := maskerOfValues(t, 10).Unmasker()
	read := func(text string, times int) time.Duration {
		runtime.GC() // what the last one left is not counted here
		start := threadTime(t)
		for range times {
			u.sent.seen = 0
			u.Unmask(text)
		}
		if u.Unread() {
			t.Fatal("the text was not read")
		}
		return threadTime(t) - start
	}
	for name, part := range longParts {
		piece := strings.Repeat(part, short/utf8.RuneCountInString(part))
		whole := strings.Repeat(piece, pieces)
		many, one := read(piece, pieces), read(whole, 1)
		times := float64(one) / float64(many)
		for try := 1; try < tries && times > most && times < 2*most; try++ {
			many, one = min(many, read(piece, pieces)), min(one, read(whole, 1))
			times = float64(one) / float64(many)
		}
		t.Logf("GROWTH|%s|%s in one|%s in %d|%.2f", name, one, many, pieces, times)
		if times > most {
			t.Errorf("%s: %d characters take %.1f times as long in one text as in %d", name, utf8.RuneCountInString(whole), times, pieces)
		}
	}
}

// threadTime is the processor time this thread has used.
func threadTime(t *testing.T) time.Duration {
	t.Helper()
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_THREAD, &r); err != nil {
		t.Fatal(err)
	}
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}
