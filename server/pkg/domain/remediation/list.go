package remediation

import (
	"math"
	"time"
)

// TaskView is one of the list's tabs (docs/specs/remediation-list.md).
type TaskView string

const (
	TaskViewDecide TaskView = "decide" // live, with nobody assigned
	TaskViewDoing  TaskView = "doing"  // live, assigned
	TaskViewDone   TaskView = "done"   // closed, canceled or archived
)

// IsValid reports whether v is a known view.
func (v TaskView) IsValid() bool {
	return v == TaskViewDecide || v == TaskViewDoing || v == TaskViewDone
}

// States returns the task states the view holds.
func (v TaskView) States() []TaskState {
	out := []TaskState{}
	for _, s := range AllTaskStates() {
		if s.IsTerminal() == (v == TaskViewDone) {
			out = append(out, s)
		}
	}
	return out
}

// The rank of a task is the most urgent priority level among its open
// findings (lower is more urgent). A finding without a priority class stands
// between P1 and P2 when it is critical or high, and after P3 otherwise.
const (
	RankP0                 = 0
	RankP1                 = 10
	RankUnclassifiedSevere = 15
	RankP2                 = 20
	RankP3                 = 30
	RankUnclassified       = 40
	RankNothingOpen        = 50
)

// LevelUnclassified is the level of a finding without a priority class.
const LevelUnclassified = "unclassified"

func rankLevel(rank int) string {
	switch rank {
	case RankP0:
		return "P0"
	case RankP1:
		return "P1"
	case RankP2:
		return "P2"
	case RankP3:
		return "P3"
	}
	return LevelUnclassified
}

// TaskSignals is what the urgency order reads about one task, in the order it
// reads it. For a restricted reader every value is over the findings they may
// see.
type TaskSignals struct {
	Rank       int
	Exploited  bool
	Blocked    bool
	PublicRepo bool
	Deadline   *time.Time
	Open       int
	// CriticalAsset: an open finding is on an asset of critical criticality.
	// It only words a difference of level; it is not a step of the order.
	CriticalAsset bool
}

// Reasons a task stands above the next one.
const (
	UrgencyPriority         = "priority"
	UrgencyCriticalAsset    = "critical_asset"
	UrgencyExploited        = "exploited"
	UrgencyNotBlocked       = "not_blocked"
	UrgencyPublicRepository = "public_repository"
	UrgencyOverdue          = "overdue"
	UrgencyDueSooner        = "due_sooner"
	UrgencyClosesMore       = "closes_more"
)

// Urgency is why a task stands above the next one in the list.
type Urgency struct {
	Code  string
	Level string // priority: P0..P3 or unclassified
	Days  int    // overdue: days past; due_sooner: days left
	Count int    // closes_more: open findings
}

func overdueDays(d *time.Time, now time.Time) int {
	if d == nil || !d.Before(now) {
		return 0
	}
	return max(int(now.Sub(*d).Hours()/24), 1)
}

func daysLeft(d, now time.Time) int {
	return int(math.Ceil(d.Sub(now).Hours() / 24))
}

// WhyUrgent names the first signal that puts the task with signals a above
// the next one with signals b, or nil when none does (equal rows say
// nothing).
func WhyUrgent(a, b TaskSignals, now time.Time) *Urgency {
	if a.Rank != b.Rank {
		if a.Rank > b.Rank {
			return nil
		}
		if a.CriticalAsset && !b.CriticalAsset {
			return &Urgency{Code: UrgencyCriticalAsset}
		}
		return &Urgency{Code: UrgencyPriority, Level: rankLevel(a.Rank)}
	}
	if a.Exploited != b.Exploited {
		if a.Exploited {
			return &Urgency{Code: UrgencyExploited}
		}
		return nil
	}
	if a.Blocked != b.Blocked {
		if b.Blocked {
			return &Urgency{Code: UrgencyNotBlocked}
		}
		return nil
	}
	if a.PublicRepo != b.PublicRepo {
		if a.PublicRepo {
			return &Urgency{Code: UrgencyPublicRepository}
		}
		return nil
	}
	if days := overdueDays(a.Deadline, now); days > 0 {
		if days > overdueDays(b.Deadline, now) {
			return &Urgency{Code: UrgencyOverdue, Days: days}
		}
	} else if a.Deadline != nil {
		left := daysLeft(*a.Deadline, now)
		if b.Deadline == nil || daysLeft(*b.Deadline, now) > left {
			return &Urgency{Code: UrgencyDueSooner, Days: left}
		}
	}
	if a.Open > b.Open {
		return &Urgency{Code: UrgencyClosesMore, Count: a.Open}
	}
	return nil
}
