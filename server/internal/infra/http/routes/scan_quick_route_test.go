package routes

import (
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Starting a quick scan, by typed target or by asset id (the inventory's row
// and bulk Scan), needs both scans:write and scans:execute: a caller missing
// either is refused with 403 before the handler runs; one holding both
// reaches it.
func TestQuickScanRoute_NeedsWriteAndExecute(t *testing.T) {
	const path = "/api/v1/scans/quick"
	w, x := permission.ScansWrite.String(), permission.ScansExecute.String()
	for name, perms := range map[string][]string{
		"only scans:write":   {w},
		"only scans:execute": {x},
		"read only":          {permission.ScansRead.String()},
		"none":               {},
	} {
		if code, reached := serveScanRoutes(t, false, perms, http.MethodPost, path); reached || code != http.StatusForbidden {
			t.Fatalf("%s: code=%d reached=%v, want 403 before the handler", name, code, reached)
		}
	}
	if code, reached := serveScanRoutes(t, false, []string{w, x}, http.MethodPost, path); !reached && code == http.StatusForbidden {
		t.Fatalf("scans:write and scans:execute: code=%d, want the handler's answer", code)
	}
}
