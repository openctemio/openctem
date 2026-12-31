package handler

// ToolNames is every tool of the registry, whoever may run it. The isolation
// test walks it, so a new tool cannot be added without a line there.
func (h *MCPHandler) ToolNames() []string {
	names := make([]string, len(h.tools))
	for i := range h.tools {
		names[i] = h.tools[i].Name
	}
	return names
}
