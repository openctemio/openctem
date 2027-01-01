package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	// A write of the password column: named in the column list or the
	// conflict branch of an INSERT, or assigned in an UPDATE, to a value or
	// to NULL (an account that keeps only its company sign-in).
	passwordWrite = regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+(public\.)?users\s*\([^)]*\bpassword_hash\b|\bUPDATE\s+(public\.)?users\b.*\bpassword_hash\s*=|\bINSERT\s+INTO\s+(public\.)?users\b.*\bDO\s+UPDATE\b.*\bpassword_hash\s*=`)
	// Any write of the authenticator.
	factorWrite = regexp.MustCompile(`(?i)\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM|MERGE\s+INTO)\s+(public\.)?user_mfa\b`)
)

// credentialWriteExceptions are the functions that write these columns
// without changing how a person signs in, each with the reason.
var credentialWriteExceptions = map[string]string{
	"internal/infra/postgres/user_repository.go insertUser":                 "a new account has no connections",
	"internal/adminbootstrap/bootstrap.go createAccount":                    "a new account has no connections",
	"internal/adminbootstrap/invite.go Invite":                              "a new account has no connections",
	"internal/infra/postgres/user_mfa_repository.go SavePendingSecret":      "a secret not confirmed yet does not sign anybody in",
	"internal/infra/postgres/user_mfa_repository.go SaveFirstPendingSecret": "a secret not confirmed yet does not sign anybody in",
	"internal/infra/postgres/user_mfa_repository.go RenewPendingSecret":     "the time of a secret not confirmed yet",
	"internal/infra/postgres/user_mfa_repository.go AdvanceStep":            "a used code, not another authenticator",
}

func writesCredentials(sql string) bool {
	return passwordWrite.MatchString(sql) || factorWrite.MatchString(sql)
}

// The patterns see every way to write the columns.
func TestCredentialWritePatterns(t *testing.T) {
	for q, want := range map[string]bool{
		"UPDATE users SET password_hash = $2 WHERE id = $1":                                                           true,
		"UPDATE users\n SET name = $2,\n password_hash = NULL WHERE id = $1":                                          true,
		"INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)":                                            true,
		"INSERT INTO users (id) VALUES ($1) ON CONFLICT (id) DO UPDATE SET password_hash = EXCLUDED.password_hash":    true,
		"INSERT INTO user_mfa (user_id) VALUES ($1) ON CONFLICT (user_id) DO UPDATE SET enabled = true":               true,
		"UPDATE user_mfa SET enabled = false":                                                                         true,
		"DELETE FROM user_mfa WHERE user_id = $1":                                                                     true,
		"DELETE FROM user_mfa_recovery_codes WHERE user_id = $1":                                                      false,
		"UPDATE users SET password_reset_token = NULL":                                                                false,
		"SELECT password_hash FROM users WHERE id = $1":                                                               false,
		"UPDATE users SET password_reset_token = CASE WHEN password_hash IS NULL THEN NULL ELSE $2 END WHERE id = $1": false,
	} {
		if got := writesCredentials(q); got != want {
			t.Errorf("%v, want %v: %s", got, want, q)
		}
	}
}

// Every function that writes a password or the second factor also records
// when (users.credentials_changed_at): that moment is what ends the person's
// connected applications.
func TestCredentialWritesRecordTheTime(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	found := map[string]bool{}
	for _, dir := range []string{"internal", "cmd", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				name := "package level"
				if f, ok := decl.(*ast.FuncDecl); ok {
					name = f.Name.Name
				}
				writes, records := false, false
				ast.Inspect(decl, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.BasicLit:
						if n.Kind != token.STRING {
							return true
						}
						q, err := strconv.Unquote(n.Value)
						if err != nil {
							t.Errorf("%s: %v", path, err)
							return true
						}
						writes = writes || writesCredentials(q)
						records = records || strings.Contains(q, "credentials_changed_at = clock_timestamp()")
					case *ast.Ident:
						records = records || n.Name == "markCredentialsChanged"
					}
					return true
				})
				if !writes {
					continue
				}
				where := filepath.ToSlash(rel) + " " + name
				found[where] = true
				if _, excepted := credentialWriteExceptions[where]; !excepted && !records {
					t.Errorf("%s writes a password or a second factor without credentials_changed_at", where)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for where := range credentialWriteExceptions {
		if !found[where] {
			t.Errorf("the exception %q matches nothing: has the function moved?", where)
		}
	}
	if len(found) < 10 {
		t.Errorf("only %d functions found: %v", len(found), found)
	}
}

// The exception above goes by function name, so its statement is checked
// too: it writes only while no authenticator is enabled, and never the active
// secret.
func TestFirstPendingSecretWritesNothingActive(t *testing.T) {
	src, err := os.ReadFile("user_mfa_repository.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(src), "func (r *UserMFARepository) SaveFirstPendingSecret(")
	if !found {
		t.Fatal("SaveFirstPendingSecret not found")
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	if !strings.Contains(body, "WHERE NOT user_mfa.enabled") {
		t.Error("the statement must write only while no authenticator is enabled")
	}
	if strings.Contains(strings.ReplaceAll(body, "pending_secret_encrypted", ""), "secret_encrypted") {
		t.Error("the statement must not write the active secret")
	}
}
