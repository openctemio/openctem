package handler

// The MCP revisions this server speaks (docs/architecture/mcp-server.md,
// "Protocol revisions").

import (
	"encoding/json"
	"net/http"
	"slices"
)

const (
	mcpProtocolLatest = "2025-11-25"
	// mcpProtocolHeader names the negotiated revision on every request after
	// the handshake (2025-06-18 and later).
	mcpProtocolHeader = "MCP-Protocol-Version"
)

// mcpProtocols are the revisions a handshake can end in, oldest first.
// 2025-03-26 is not one of them: it obliges a server to take batches, which
// came and went with it. A client that asks for it gets the revision before.
var mcpProtocols = []string{mcpProtocolVersion, "2025-06-18", mcpProtocolLatest} //nolint:gochecknoglobals // fixed list

// negotiateProtocol answers the revision of an initialize request: the one
// asked for when the server speaks it. Otherwise the oldest for an older
// client or one that names none, the latest for a newer one, which then
// decides whether to go on.
func negotiateProtocol(params json.RawMessage) string {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(params) == 0 || json.Unmarshal(params, &p) != nil {
		return mcpProtocolVersion
	}
	if slices.Contains(mcpProtocols, p.ProtocolVersion) {
		return p.ProtocolVersion
	}
	// Revisions are dates, so text order is their order.
	if p.ProtocolVersion < mcpProtocols[1] {
		return mcpProtocolVersion
	}
	return mcpProtocolLatest
}

// knownProtocolHeader reports whether a request may go on: a client that
// names no revision, or one of ours. 2025-03-26 passes, since clients that
// know only that one may name it whatever the handshake said.
func knownProtocolHeader(r *http.Request) bool {
	v := r.Header.Get(mcpProtocolHeader)
	return v == "" || v == "2025-03-26" || slices.Contains(mcpProtocols, v)
}
