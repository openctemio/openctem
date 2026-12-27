package exposure

// leakedTitle stands for the title of a leaked credential where the title may
// not be shown: it names the account.
const leakedTitle = "Leaked credential"

// IsLeakedCredential says whether the exposure is a leaked account or secret,
// which has its own read and write permissions.
func (e *ExposureEvent) IsLeakedCredential() bool { return e.eventType == EventTypeCredentialLeaked }

// PublicTitle is the title for places read by people who may not see leaked
// accounts: messages to channels and the audit log.
func (e *ExposureEvent) PublicTitle() string { return PublicTitle(e.eventType, e.title) }

// PublicTitle is ExposureEvent.PublicTitle for a title read on its own.
func PublicTitle(t EventType, title string) string {
	if t == EventTypeCredentialLeaked {
		return leakedTitle
	}
	return title
}
