package server

import "github.com/openctemio/openctem/server/internal/infra/http/handler"

// newMCPReads gives the MCP server the services behind its read tools
// (docs/specs/agent-reads.md). A service that is not there stays a nil
// interface, so its tool is not there either.
func newMCPReads(svc *Services, repos *Repositories) handler.MCPReads {
	var r handler.MCPReads
	if svc.Vulnerability != nil {
		r.Vulnerabilities = svc.Vulnerability
	}
	if svc.DataScope != nil {
		r.Scope = svc.DataScope
	}
	if svc.ThreatAlerts != nil {
		r.Threats = svc.ThreatAlerts
	}
	if repos.IOC != nil {
		r.Indicators, r.Matches = repos.IOC, repos.IOC
	}
	if svc.ThreatActor != nil {
		r.Actors = svc.ThreatActor
	}
	if svc.AIKnowledge != nil {
		r.Knowledge = svc.AIKnowledge
	}
	if svc.Dashboard != nil {
		r.Figures = svc.Dashboard
	}
	if svc.AITriage != nil {
		r.AIAnswers = svc.AITriage
	}
	if svc.CredentialImport != nil {
		r.Accounts = svc.CredentialImport
	}
	return r
}
