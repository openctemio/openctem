package auth

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// factorReaders lists every file that reads an account's authenticator, with
// how it treats one that counts only in some organizations. A new reader fails
// this test until it says so here, and a row in the DB tests shows it.
var factorReaders = map[string]string{
	"internal/adminbootstrap/bootstrap.go":                     "deletes it with a replaced administrator",
	"internal/adminbootstrap/promote.go":                       "refused for the console",
	"internal/app/auth/admin_promotion.go":                     "refused for the console",
	"internal/app/auth/company_factor.go":                      "sets it up and replaces it",
	"internal/app/auth/connection_factor.go":                   "counts in its organizations",
	"internal/app/auth/fresh_totp.go":                          "counts in its organizations",
	"internal/app/auth/idp_binding.go":                         "counts in its organizations",
	"internal/app/auth/mfa.go":                                 "asked at sign-in; per organization elsewhere",
	"internal/app/auth/mfa_admin_reset.go":                     "removes it; only for a member of that organization alone",
	"internal/app/auth/mfa_console_reset.go":                   "removes it",
	"internal/app/auth/mfa_policy_hold.go":                     "replacement and turning off refused where it does not count",
	"internal/app/auth/stepup.go":                              "counts in its organizations",
	"internal/infra/postgres/account_deletion_repository.go":   "deletes it with the account",
	"internal/infra/postgres/connection_usage_repository.go":   "counts in its organizations",
	"internal/infra/postgres/member_lifecycle_repository.go":   "deletes it with the account",
	"internal/infra/postgres/mfa_access_repository.go":         "counts in its organizations",
	"internal/infra/postgres/mfa_people_repository.go":         "counts in its organizations",
	"internal/infra/postgres/ownership_transfer_repository.go": "counts in its organizations",
	"internal/infra/postgres/platform_user_directory.go":       "console list: whether an authenticator exists, decides nothing",
	"internal/infra/postgres/security_overview_repository.go":  "counts in its organizations",
	"internal/infra/postgres/session_repository.go":            "a step-up of one that counts only in some organizations stands where it was made",
	"internal/infra/postgres/sso_enforcement_repository.go":    "counts in its organizations",
	"internal/infra/postgres/tenant_first_owner.go":            "counts in its organizations",
	"internal/infra/postgres/tenant_repository.go":             "counts in its organizations",
	"internal/infra/postgres/user_mfa_repository.go":           "stores the authenticator",
	"pkg/domain/mfa/mfa.go":                                    "declares the read",
}

func TestCompanyFactor_EveryReaderIsListed(t *testing.T) {
	read := regexp.MustCompile(`GetFactor\(|(FROM|JOIN) user_mfa\b`)
	root := os.DirFS(filepath.Join("..", "..", ".."))
	var found []string
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := fs.WalkDir(root, dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := fs.ReadFile(root, path)
			if err == nil && read.Match(src) {
				found = append(found, path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range found {
		if factorReaders[path] == "" {
			t.Errorf("%s reads an authenticator: say how it treats one that counts only in some organizations", path)
		}
	}
	for path := range factorReaders {
		if !slices.Contains(found, path) {
			t.Errorf("%s no longer reads an authenticator: remove its row", path)
		}
	}
}
