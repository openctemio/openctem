package server

import (
	"path/filepath"

	"github.com/openctemio/openctem/server/internal/tools/assetcanoncmd"
	"github.com/openctemio/openctem/server/internal/tools/bootstrapadmin"
	"github.com/openctemio/openctem/server/internal/tools/citrustscopeplan"
	"github.com/openctemio/openctem/server/internal/tools/compliancechecks"
	"github.com/openctemio/openctem/server/internal/tools/findingpractice"
	"github.com/openctemio/openctem/server/internal/tools/findingsourcebackfill"
	"github.com/openctemio/openctem/server/internal/tools/openworkrecountcmd"
	"github.com/openctemio/openctem/server/internal/tools/provideraddrcmd"
	"github.com/openctemio/openctem/server/internal/tools/receiptreattribute"
	"github.com/openctemio/openctem/server/internal/tools/recoverykit"
	"github.com/openctemio/openctem/server/internal/tools/refingerprintcmd"
	"github.com/openctemio/openctem/server/internal/tools/repomerge"
	"github.com/openctemio/openctem/server/internal/tools/slacorrect"
)

// The operator commands of the API image are links to this binary, so the
// image carries one copy of the packages they share with the server instead
// of one static binary each (each linked most of the API, about 20 MB). The
// name the binary was started under picks the command; each command keeps
// its own flags and exits when done. The commands run with the privileges of
// whoever starts them: this changes how they are packaged, not who may run
// them.
var tools = map[string]func(){
	"asset-canonical":         assetcanoncmd.Main,
	"bootstrap-admin":         bootstrapadmin.Main,
	"refingerprint":           refingerprintcmd.Main,
	"repomerge":               repomerge.Main,
	"ci-trust-scope-plan":     citrustscopeplan.Main,
	"receipt-reattribute":     receiptreattribute.Main,
	"finding-practice":        findingpractice.Main,
	"sla-correct":             slacorrect.Main,
	"finding-source-backfill": findingsourcebackfill.Main,
	"compliance-checks":       compliancechecks.Main,
	"provider-addresses":      provideraddrcmd.Main,
	"recovery-kit":            recoverykit.Main,
	"open-work-recount":       openworkrecountcmd.Main,
}

// toolFor returns the command named by argv0, or nil for the server.
func toolFor(argv0 string) func() {
	return tools[filepath.Base(argv0)]
}
