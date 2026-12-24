package safetext

// MaskPersonal masks the personal data a pattern can recognise.
func MaskPersonal(s string) string { return MaskEmails(s) }
