package audit

// External attack-surface sync links (docs/architecture/external-asm-sync.md).
// Events carry the link name, its status and error classes; never a key, a
// pairing code or object content.

const (
	ActionEdgeLinkCreated        Action = "edge_link.created"
	ActionEdgeLinkHelloReceived  Action = "edge_link.hello_received"
	ActionEdgeLinkApproved       Action = "edge_link.approved"
	ActionEdgeLinkApproveRefused Action = "edge_link.approve_refused"
	ActionEdgeLinkRevoked        Action = "edge_link.revoked"
	ActionEdgeLinkKeysWiped      Action = "edge_link.keys_wiped"
	ActionEdgeLinkPairingExpired Action = "edge_link.pairing_expired"
	ActionEdgeLinkObjectRefused  Action = "edge_link.object_refused"
)

// ResourceTypeEdgeLink is one link between an organization and an edge
// sensor.
const ResourceTypeEdgeLink ResourceType = "edge_link"

var _ = registerActions("edge_link", map[Action]Severity{
	ActionEdgeLinkCreated:        SeverityCritical,
	ActionEdgeLinkHelloReceived:  SeverityMedium,
	ActionEdgeLinkApproved:       SeverityCritical,
	ActionEdgeLinkApproveRefused: SeverityHigh,
	ActionEdgeLinkRevoked:        SeverityCritical,
	ActionEdgeLinkKeysWiped:      SeverityHigh,
	ActionEdgeLinkPairingExpired: SeverityMedium,
	ActionEdgeLinkObjectRefused:  SeverityCritical,
})

func init() {
	configResourceTypes[ResourceTypeEdgeLink] = struct{}{}
}
