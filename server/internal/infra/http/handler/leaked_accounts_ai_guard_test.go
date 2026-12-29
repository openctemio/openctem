package handler

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Leaked accounts and their passwords stay away from AI: no tool of the MCP
// server or the assistant, and no AI feature, reads the exposure store, where
// they live. A new tool that needs exposures must leave this kind out, prove
// it with a planted account, and be listed here.
func TestAIAndMCP_DoNotReadTheExposureStore(t *testing.T) {
	// Names and counts only; the test beside each plants an account.
	proven := map[string]string{"mcp_leaked_account_tools.go": "../../../server/mcp_reads_db_test.go"}
	reads := regexp.MustCompile(`exposure_events|/(app|domain)/exposure"|CredentialImportService|domain/credential"`)
	groups := []string{"mcp*.go", "assistant*.go", "../../postgres/ai*.go",
		"../../../app/ai*/*.go", "../../../app/assistant/*.go", "../../../app/mcpoauth/*.go", "../../../app/tenantai/*.go", "../../../app/platformai/*.go"}
	for _, g := range groups {
		files, err := filepath.Glob(g)
		if err != nil || len(files) == 0 {
			t.Fatalf("%s matches nothing (%v): update the list", g, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if proof := proven[f]; proof != "" {
				test, err := os.ReadFile(proof)
				if err != nil || !strings.Contains(string(test), "func TestMCP_LeakedAccountsAreNamesAndCounts(") {
					t.Errorf("%s reads leaked accounts and its test is gone (%v)", f, err)
				}
				continue
			}
			if m := reads.Find(src); m != nil {
				t.Errorf("%s reads leaked accounts (%s)", f, m)
			}
		}
	}
}
