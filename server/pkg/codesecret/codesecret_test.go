package codesecret

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

const hid = "********"

// Each value is made up. want "" means the line stays as it is.
func TestMask(t *testing.T) {
	for _, c := range []struct{ name, path, in, want string }{
		{"env", ".env", "DB_PASSWORD=example-value-1", "DB_PASSWORD=" + hid},
		{"env, short name", ".env", "DB_PASS=abcxyz", "DB_PASS=" + hid},
		{"env with a comment", ".env", "API_TOKEN=abc12345 # rotate in May", "API_TOKEN=" + hid + " # rotate in May"},
		{"env, spaces in the value", ".env", "DB_PASSWORD=two words", "DB_PASSWORD=" + hid},
		{"export", "deploy.sh", "export DB_PASSWORD=abc12345", "export DB_PASSWORD=" + hid},
		{"export without a path", "", "export DB_PASSWORD=abc12345", "export DB_PASSWORD=" + hid},
		{"before a command", "run.sh", "DB_PASSWORD=abcxyz ./serve --port 80", "DB_PASSWORD=" + hid + " ./serve --port 80"},
		{"option with =", "run.sh", "tool --password=abcxyz -v", "tool --password=" + hid + " -v"},
		{"option with a space", "run.sh", "tool --api-token abcxyz -v", "tool --api-token " + hid + " -v"},
		{"container option", "run.sh", "docker run -e DB_PASSWORD=abcxyz image", "docker run -e DB_PASSWORD=" + hid + " image"},
		{"Dockerfile", "Dockerfile", "ENV API_KEY abc12345", "ENV API_KEY " + hid},
		{"YAML", "a.yaml", "  password: example-value-1", "  password: " + hid},
		{"YAML with a comment", "a.yaml", "password: abcxyz # change me", "password: " + hid + " # change me"},
		{"YAML quoted, apostrophe", "a.yaml", `password: "it's-1234"`, `password: "` + hid + `"`},
		{"YAML number", "a.yaml", "password: 12345678", "password: " + hid},
		{"YAML starts with $", "a.yaml", "password: $ecret-value", "password: " + hid},
		{"YAML starts with @", "a.yaml", "password: '@bc-12345'", "password: '" + hid + "'"},
		{"YAML list", "compose.yaml", "  - DB_PASSWORD=abcxyz", "  - DB_PASSWORD=" + hid},
		{"YAML quoted list", "compose.yaml", `  - "DB_PASSWORD=abcxyz"`, `  - "DB_PASSWORD=` + hid + `"`},
		{"YAML commented out", "a.yaml", "# password: abc12345", "# password: " + hid},
		{"name and value", "pod.yaml", "- name: DB_PASSWORD\n  value: abcxyz\n- name: MODE\n  value: fast",
			"- name: DB_PASSWORD\n  value: " + hid + "\n- name: MODE\n  value: fast"},
		{"YAML block", "a.yaml", "password: |\n  line one\n\n  line two\nuser: app", "password: |\n  " + hid + "\n\n  " + hid + "\nuser: app"},
		{"JSON name and value", "task.json", "\"name\": \"DB_PASSWORD\",\n\"value\": \"abcxyz\"", "\"name\": \"DB_PASSWORD\",\n\"value\": \"" + hid + "\""},
		{"JSON name and value on one line", "task.json", `{"name": "DB_PASSWORD", "value": "abc xyz"}, {"name": "MODE", "value": "fast"}`,
			`{"name": "DB_PASSWORD", "value": "` + hid + `"}, {"name": "MODE", "value": "fast"}`},
		{"YAML flow map", "a.yaml", "db: {user: app, password: abcxyz, port: 5432}", "db: {user: app, password: " + hid + ", port: 5432}"},
		{"XML element", "settings.xml", "  <password>abcxyz</password>", "  <password>" + hid + "</password>"},
		{"XML pair", "web.config", `<add key="DbPassword" value="abcxyz" />`, `<add key="DbPassword" value="` + hid + `" />`},
		{"XML reference", "settings.xml", "<password>${env.DB_PASSWORD}</password>", ""},
		{"properties", "a.properties", "spring.datasource.password=abcxyz", "spring.datasource.password=" + hid},
		{"properties, looks like a call", "a.properties", "db.password=abc(1)", "db.password=" + hid},
		{"INI", "a.ini", "secret_key = abcxyz", "secret_key = " + hid},
		{"camel case", "a.json", `"clientSecret": "abc",`, `"clientSecret": "` + hid + `",`},
		{"CRLF", "a.env", "A=1\r\nDB_PASSWORD=abcxyz\r\nB=2", "A=1\r\nDB_PASSWORD=" + hid + "\r\nB=2"},
		{"non-ASCII", "a.yaml", "password: mật-khẩu-1", "password: " + hid},
		{"URL parameter in code", "a.go", `get("https://example.com/x?token=abc123def456&v=1")`, `get("https://example.com/x?token=` + hid + `&v=1")`},

		{"call", "", "password = getPassword()", ""},
		{"call in Go", "a.go", "password = getPassword()", ""},
		{"call in a script inside YAML", "a.yaml", `  db_password = get_value("db.password", None)`, ""},
		{"call in configuration", "a.yaml", "password = getPassword()", ""},
		{"type", "", "token: string", ""},
		{"type in TypeScript", "a.ts", "  token: string;", ""},
		{"comparison", "a.go", "if password == nil {", ""},
		{"comparison without a path", "", "if password == nil", ""},
		{"variable", "a.yaml", "secret: ${NAME}", ""},
		{"shell variable", "run.sh", "DB_PASSWORD=$DB_PASSWORD_FILE", ""},
		{"shell argument", "run.sh", `token="$2"`, ""},
		{"template", "a.yaml", "password: {{ .Values.password }}", ""},
		{"workflow secret", "ci.yml", "token: ${{ secrets.TOKEN }}", ""},
		{"permission", "ci.yml", "id-token: write", ""},
		{"empty", ".env", "DB_PASSWORD=", ""},
		{"nested", "a.yaml", "secret:\n  name: app", ""},
		{"file", "a.yaml", "password: /run/secrets/db", ""},
		{"key file", "a.yaml", "private_key: tls/server.key", ""},
		{"name goes on", "a.yaml", "secretName: app\npassword_min_length: 12\ntoken_url: https://example.com", ""},
		{"count", "a.yaml", "max_tokens: 4096", ""},
		{"version", "a.yaml", "request-token: ^1.2.3", ""},
		{"environment in a script without a known extension", "Jenkins", "{ token: process.env.API_TOKEN }", ""},
		{"argument in code", "a.py", "connect(user=user, password=password)", ""},
		{"field in code", "a.go", "cfg.Password = other.Password", ""},
		{"Terraform reference", "main.tf", "password = var.db_password", ""},
		{"text of a page", "web/locales/fr.yml", "password: Mot de passe", ""},
		{"prose", "README.md", "Password: at least 12 characters", ""},
		{"masked before", ".env", "DB_PASSWORD=" + hid, ""},
		{"masked with a prefix", ".env", "API_KEY=AKIA********", ""},
		{"masked with a word", ".env", "DB_PASSWORD=REDACTED\nAPI_KEY=[REDACTED]", "DB_PASSWORD=" + hid + "\nAPI_KEY=[REDACTED]"},
		{"masked by another tool", ".env", "DB_PASSWORD=***\nAPI_KEY=\u2022\u2022\u2022\u2022", ""},
		{"placeholder of the evidence", ".env", "DB_PASSWORD=\u00absecret:password#1\u00bb", ""},
		{"private key, masked", "a.yaml", "private_key: -----BEGIN PRIVATE KEY-----REDACTED-----END PRIVATE KEY-----", ""},
		{"asterisks inside a value", ".env", "DB_PASSWORD=abc***xyz-12", "DB_PASSWORD=" + hid},
		{"asterisks inside a long value", ".env", "DB_PASSWORD=abcd********xyz", "DB_PASSWORD=" + hid},
		{"bullets inside a value", ".env", "DB_PASSWORD=abc\u2022\u2022\u2022xyz", "DB_PASSWORD=" + hid},
		{"the word inside a value", ".env", "DB_PASSWORD=abcREDACTED12", "DB_PASSWORD=" + hid},
		{"starts like a placeholder", ".env", "DB_PASSWORD=\u00ababcxyz12", "DB_PASSWORD=" + hid},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := c.want
			if want == "" {
				want = c.in
			}
			got := Mask(c.in, c.path)
			if got != want {
				t.Fatalf("Mask(%q)\n got %q\nwant %q", c.in, got, want)
			}
			if again := Mask(got, c.path); again != got {
				t.Fatalf("a second pass changed it: %q", again)
			}
		})
	}
}

// What the shared masking of the report format hides stays hidden.
func TestMask_KeepsTheQuotedAndTokenRules(t *testing.T) {
	const pw = "Example-Value-1234567"
	for _, in := range []string{`conn(password="` + pw + `")`, "url = postgres://app:" + pw + "@db.example.com/x"} {
		if got := Mask(in, "a.py"); strings.Contains(got, pw) {
			t.Errorf("shown: %q", got)
		}
	}
}

// The quick look never lets a form of the shared rules pass.
func TestMask_QuickLookMissesNoSharedForm(t *testing.T) {
	long := strings.Repeat("Ab3", 14)
	for _, in := range []string{
		"x AKIA" + "ABCDEFGHIJ234567", "x ASIA" + "ABCDEFGHIJ234567", "x ghp_" + long, "x gho_" + long, "x ghu_" + long, "x ghs_" + long, "x ghr_" + long,
		"x github_pat_" + long, "x glpat-" + long, "x xoxb-" + long, "x xoxa-" + long, "x xoxp-" + long, "x xoxr-" + long, "x xoxs-" + long,
		"x sk_live_" + long, "x rk_live_" + long, "x AIza" + long[:35], "x eyJ" + long + ".eyJ" + long + "." + long,
		"db://app:" + long + "@db.example.com", "-----BEGIN RSA PRIVATE KEY-----\n" + long + "\n-----END RSA PRIVATE KEY-----",
		`Password: "` + long + `"`, `passwd="` + long + `"`, `passphrase = '` + long + `'`, `PWD="` + long + `"`, `client_secret="` + long + `"`,
		"token = `" + long + "`", `api_key="` + long + `"`, `apiKey: "` + long + `"`, `access-key="` + long + `"`, `private_key="` + long + `"`,
		`authKey="` + long + `"`, `credentials="` + long + `"`,
	} {
		if ctis.RedactCodeSecrets(in) == in {
			t.Errorf("the shared rules do not know this form any more: %.30q", in)
		}
		if got := Mask(in, "a.go"); strings.Contains(got, long[:20]) || strings.Contains(got, "ABCDEFGHIJ") {
			t.Errorf("shown: %.60q", got)
		}
	}
}

func FuzzMask(f *testing.F) {
	for _, s := range []string{"password: |\n  a\n b", "- name: TOKEN\n  value: x", "PASSWORD=\"", "--token a", "key: 'x", "token:\r\n", "ENV KEY x"} {
		f.Add(s, "a.yaml")
		f.Add(s, "")
	}
	for _, c := range codeForms {
		line, _, _ := splitForm(c.line)
		f.Add(line, c.file)
	}
	f.Fuzz(func(t *testing.T, s, path string) {
		once := Mask(s, path)
		if in := ctis.RedactCodeSecrets(s); in != s && Received(in, path) != Received(s, path) {
			t.Fatalf("the quick look passed over %q", s)
		}
		if strings.Count(once, "\n") != strings.Count(Received(s, path), "\n") {
			t.Fatalf("line breaks changed: %q -> %q", s, once)
		}
		received := Received(s, path)
		if Received(received, path) != received {
			t.Fatalf("not stable: %q -> %q -> %q", s, received, Received(received, path))
		}
		// A literal that is hidden can change how broken code behind it reads.
		if twice := Mask(once, path); len(s) < 200 && Mask(Mask(twice, path), path) != Mask(twice, path) {
			t.Fatalf("never stable: %q -> %q -> %q", s, once, twice)
		}
	})
}

func BenchmarkMask(b *testing.B) {
	config := strings.Repeat("  replicas: 3\n  password: example-value-1\n  image: example/app\n", 4)
	plain := strings.Repeat("\tif err := run(ctx, name); err != nil {\n\t\treturn fmt.Errorf(\"run %s: %w\", name, err)\n\t}\n", 4)
	quoted := strings.Repeat("\tif err := login(name, tokens[name]); err != nil {\n\t\tpassword := \"Example-Value-1234\"\n\t}\n", 4)
	for name, page := range map[string][]string{
		"plain code":                  {plain},
		"one in ten holds a password": {quoted, plain, plain, plain, plain, plain, plain, plain, plain, plain},
		"every one, configuration":    {config},
		"every one, quoted":           {quoted},
	} {
		b.Run("page of 100 findings, "+name, func(b *testing.B) {
			for b.Loop() {
				for i := range 100 {
					Mask(page[i%len(page)], "a.go")
				}
			}
		})
	}
	for name, s := range map[string]string{
		"credentials": strings.Repeat("  replicas: 3\n  password: example-value-1\n  image: example/app\n", 14),
		"plain code":  strings.Repeat("\tif err := run(ctx, name); err != nil {\n\t\treturn fmt.Errorf(\"run %s: %w\", name, err)\n\t}\n", 10),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(s)))
			for b.Loop() {
				Mask(s, "a.yaml")
			}
		})
		b.Run(name+", shared rules only", func(b *testing.B) {
			b.SetBytes(int64(len(s)))
			for b.Loop() {
				ctis.RedactCodeSecrets(s)
			}
		})
	}
}
