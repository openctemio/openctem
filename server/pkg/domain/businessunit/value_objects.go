package businessunit

// Criticality represents the business criticality of a business unit.
// Values mirror the platform-wide criticality scale used by asset groups
// and business services (critical|high|medium|low).
type Criticality string

const (
	CriticalityCritical Criticality = "critical"
	CriticalityHigh     Criticality = "high"
	CriticalityMedium   Criticality = "medium"
	CriticalityLow      Criticality = "low"
)

func (c Criticality) String() string { return string(c) }

func (c Criticality) IsValid() bool {
	switch c {
	case CriticalityCritical, CriticalityHigh, CriticalityMedium, CriticalityLow:
		return true
	}
	return false
}

// ParseCriticality parses a string into a Criticality, reporting validity.
func ParseCriticality(s string) (Criticality, bool) {
	c := Criticality(s)
	return c, c.IsValid()
}

// RiskTolerance represents how much residual risk a business unit accepts.
type RiskTolerance string

const (
	RiskToleranceLow    RiskTolerance = "low"
	RiskToleranceMedium RiskTolerance = "medium"
	RiskToleranceHigh   RiskTolerance = "high"
)

func (t RiskTolerance) String() string { return string(t) }

func (t RiskTolerance) IsValid() bool {
	switch t {
	case RiskToleranceLow, RiskToleranceMedium, RiskToleranceHigh:
		return true
	}
	return false
}

// ParseRiskTolerance parses a string into a RiskTolerance, reporting validity.
func ParseRiskTolerance(s string) (RiskTolerance, bool) {
	t := RiskTolerance(s)
	return t, t.IsValid()
}

// rank orders the criticality scale (critical highest); 0 for an unknown or
// empty value.
func (c Criticality) rank() int {
	switch c {
	case CriticalityCritical:
		return 4
	case CriticalityHigh:
		return 3
	case CriticalityMedium:
		return 2
	case CriticalityLow:
		return 1
	}
	return 0
}

// CriticalityLowered reports whether changing a criticality from one value to
// another lowers it on the shared scale (critical, high, medium, low). Business
// units and business services use the same scale: a lower value can lower the
// effective criticality of every linked asset, and so the priority of its
// findings. An unknown or empty "to" never counts as lowering (it is refused
// as invalid or leaves the value as it is).
func CriticalityLowered(from, to string) bool {
	t := Criticality(to).rank()
	return t > 0 && t < Criticality(from).rank()
}
