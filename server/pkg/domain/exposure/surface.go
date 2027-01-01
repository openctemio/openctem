package exposure

import "slices"

// The attack surface pages count one set of exposures: the types below, on
// attributed assets (docs/architecture/exposure-taxonomy.md, "What the attack
// surface counts"). The overview figures, "Fix first" and the list behind
// them all read this file.

// UnproducedEventTypes are the declared types nothing in the platform writes
// today. They are left out of the attack surface figures, so a figure never
// names a category no check can fill. A type that gets a producer moves to
// SurfaceEventTypes; the package tests fail until it does.
func UnproducedEventTypes() []EventType {
	return []EventType{
		EventTypePortClosed,
		EventTypeServiceChanged,
		EventTypeSubdomainRemoved,
		EventTypeBucketPublic,
		EventTypeBucketPrivate,
		EventTypeRepoPublic,
		EventTypeRepoPrivate,
		EventTypeAPIRemoved,
		EventTypeDNSChange,
		EventTypeIdentityMFAGap,
		EventTypeIdentityStalePrincipal,
		EventTypeIdentityOverprivileged,
		EventTypeMCPServerExposed,
		EventTypeMailServerBlocklisted,
	}
}

// SurfaceEventTypes are the exposure types of the attack surface: every type
// something writes (scanners, monitors, template and content rules, imports).
func SurfaceEventTypes() []EventType {
	unproduced := UnproducedEventTypes()
	return slices.DeleteFunc(AllEventTypes(), func(t EventType) bool { return slices.Contains(unproduced, t) })
}
