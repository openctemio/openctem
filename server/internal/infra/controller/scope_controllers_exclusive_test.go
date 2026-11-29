package controller

import "testing"

// The scope proof and program controllers call external services or send
// alerts; with several API replicas exactly one runs each tick.
func TestScopeControllers_AreExclusive(t *testing.T) {
	for _, c := range []Exclusive{
		&DomainReverifyController{},
		&ProgramAssignmentController{},
		&ProgramFeedController{},
		&ProgramSyncController{},
	} {
		if !c.Exclusive() {
			t.Fatalf("%T must run on one replica at a time", c)
		}
	}
}
