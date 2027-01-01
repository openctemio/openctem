package sensor

// Where a sensor stands (docs/architecture/sensors.md). A person who manages
// sensors sets it; nothing a sensor sends about itself changes it, because
// "seen from the internet" raises what a finding means and a sensor is not
// trusted to claim that.

// Position is where a sensor stands.
type Position string

const (
	// PositionUnknown is a sensor nobody has answered for. It never counts
	// as the view from outside.
	PositionUnknown Position = ""
	// PositionInside is a sensor in the network it scans.
	PositionInside Position = "inside"
	// PositionOutside is a sensor on the internet, outside the networks of
	// the organization.
	PositionOutside Position = "outside"
)

// IsSet reports whether p is an answer: inside or outside.
func (p Position) IsSet() bool { return p == PositionInside || p == PositionOutside }

// IsValid reports whether p is an answer or the absence of one.
func (p Position) IsValid() bool { return p == PositionUnknown || p.IsSet() }
