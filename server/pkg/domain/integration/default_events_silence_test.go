package integration

import "testing"

// A channel nobody configured hears that a sensor is gone and that a deadline
// is close (docs/specs/silent-sensor-notices.md, R1).
func TestNewChannelHearsAboutAGoneSensorAndACloseDeadline(t *testing.T) {
	ext := NewNotificationExtension(ID{})
	for _, et := range []EventType{EventTypeSensorOffline, EventTypeSLAWarning} {
		if !ext.ShouldNotifyEventType(et) {
			t.Errorf("a new channel does not deliver %s", et)
		}
		if SeverityFilterApplies(et) {
			t.Errorf("%s is dropped by the severity filter of a new channel", et)
		}
	}
}
