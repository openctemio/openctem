package handler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/module"
)

// The response always carries the list of parts that could not be read, and
// only their names (docs/specs/dashboard-read-errors.md).
func TestBuildDashboardResponse_UnavailableIsAlwaysAList(t *testing.T) {
	t.Parallel()

	whole, err := json.Marshal(buildDashboardResponse(&module.DashboardStats{Unavailable: []string{}}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(whole), `"unavailable":[]`) {
		t.Errorf("a fully read answer must say unavailable: [], got %s", whole)
	}

	// A nil list in the service still reaches the client as a list.
	nilList, _ := json.Marshal(buildDashboardResponse(&module.DashboardStats{}))
	if !strings.Contains(string(nilList), `"unavailable":[]`) {
		t.Errorf("a nil list must be written as [], got %s", nilList)
	}

	part, _ := json.Marshal(buildDashboardResponse(&module.DashboardStats{Unavailable: []string{"findings"}}))
	if !strings.Contains(string(part), `"unavailable":["findings"]`) {
		t.Errorf("the part name must be listed, got %s", part)
	}
}
