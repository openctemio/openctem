package handler

import (
	"strconv"
	"strings"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// exclusionReducedMessage is the language-neutral notice that an exclusion
// in effect was shortened, removed or deactivated (scope.exclusion_<action>).
func exclusionReducedMessage(action, kind, pattern string) *notificationdom.Message {
	return notificationdom.Msg("scope.exclusion_"+action, "type", kind, "pattern", pattern)
}

// exclusionExtendedMessage is the notice that an exclusion in effect got a
// later end (from_at and until_at are times).
func exclusionExtendedMessage(kind, pattern, from, until string) *notificationdom.Message {
	return notificationdom.Msg("scope.exclusion_extended", "type", kind, "pattern", pattern, "from_at", from, "until_at", until)
}

// t2DurationMessage is the notice that the longest intrusive entry changed.
// The duration is a nested message, "permanent" or a number of days
// (scope.t2_duration.days), never the stored code ("30d").
func t2DurationMessage(duration, reason string) *notificationdom.Message {
	d := notificationdom.Msg("scope.t2_duration.permanent")
	if n, ok := t2Days(duration); ok {
		d = notificationdom.Msg("scope.t2_duration.days", "days", n)
	}
	return notificationdom.Msg("scope.t2_duration_changed", "duration", d, "reason", reason)
}

// t2DurationText is the English body of the same notice, in plain words.
func t2DurationText(duration, reason string) string {
	words := "permanent"
	if n, ok := t2Days(duration); ok {
		words = notifymsg.Counted(n, "day", "days")
	}
	return "An owner changed how long intrusive scope entries may last to " + words + ". Reason: " + reason
}

// t2Days is the number of days of a day code ("30d"); false for
// "permanent" and anything else.
func t2Days(duration string) (int, bool) {
	num, ok := strings.CutSuffix(duration, "d")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(num)
	return n, err == nil && n > 0
}
