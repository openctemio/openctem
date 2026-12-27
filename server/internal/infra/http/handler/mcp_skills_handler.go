package handler

import (
	"net/http"
	"strconv"

	"github.com/openctemio/openctem/server/internal/app/skillpack"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MCPSkillsHandler serves the skills for AI applications as a file, so that
// they can be installed without internet access.
type MCPSkillsHandler struct {
	logger *logger.Logger
}

// NewMCPSkillsHandler builds the handler.
func NewMCPSkillsHandler(log *logger.Logger) *MCPSkillsHandler {
	return &MCPSkillsHandler{logger: log.With("handler", "mcp-skills")}
}

// Download serves GET /api/v1/mcp-access/skills.
// @Summary      Download the skills for AI applications
// @Description  The skills that show an AI application how to use the MCP server, as a zip file: the whole package with its README, or one skill for applications that take one skill for each file. The content is part of the server and the same for every organization.
// @Tags         MCP
// @Produce      application/zip
// @Security     BearerAuth
// @Param        skill  query     string  false  "Name of one skill; without it the whole package"
// @Success      200    {file}    binary
// @Failure      404    {object}  apierror.Error
// @Router       /mcp-access/skills [get]
func (h *MCPSkillsHandler) Download(w http.ResponseWriter, r *http.Request) {
	pack := skillpack.Default
	name, build := skillpack.ZipRoot+"-"+pack.Version, pack.Zip
	if q := r.URL.Query(); q.Has("skill") {
		name = q.Get("skill")
		build = func() ([]byte, error) { return pack.SkillZip(name) }
	}
	b, err := build()
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "Skill")
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "application/zip")
	hd.Set("Content-Disposition", contentDisposition("attachment", name+".zip"))
	hd.Set("Content-Length", strconv.Itoa(len(b)))
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "private, no-cache")
	_, _ = w.Write(b)
}
