package aimask

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// codeMasker is a masker for lines of code of an organization that owns these
// names: every name in the text was looked up.
func codeMasker(t *testing.T, text, file string, own ...string) *Masker {
	t.Helper()
	m := newMasker(t, FullPolicy())
	m.CheckedNames(CodeNames(text, file), own)
	return m
}

// An identifier that only looks like a host stays; everything else is masked as
// before.
func TestMaskCode(t *testing.T) {
	const own = "acme-shop.com"
	for name, tc := range map[string]struct {
		file, text string
		keep, gone []string
		same       bool // the same as any other text
	}{
		"value of a request":           {file: "a.js", text: "res.sendFile(\"/data/\" + req.query.name)", keep: []string{"req.query.name"}},
		"python":                       {file: "a.py", text: "obj = pickle.loads(request.data)", keep: []string{"request.data"}},
		"java import":                  {file: "A.java", text: "import org.apache.commons.io;\nimport com.partner.app.Client;", keep: []string{"org.apache.commons.io", "com.partner.app"}},
		"after a word of the language": {file: "a.ts", text: "if (x) return req.body.name\n", keep: []string{"return req.body.name"}},
		"lifetime":                     {file: "a.rs", text: "fn f<'a>(r: &'a R) { run(r.params.name) }", keep: []string{"r.params.name"}},

		"own domain in an import":           {file: "A.java", text: "import com.acme-shop.app;\nimport com.globex.app.Pay;", keep: []string{"com.globex.app"}, gone: []string{"com.acme-shop.app"}},
		"own domain forwards":               {file: "a.py", text: "x = acme-shop.com.app", gone: []string{own}},
		"own host as an identifier":         {file: "a.js", text: "connect(db7.payroll.app)", gone: []string{"payroll.app"}},
		"own host of one word":              {file: "a.js", text: "connect(vault9.config.app)", gone: []string{"config.app"}},
		"host in a string":                  {file: "a.js", text: `fetch("api.partner.com"); go(req.query.name)`, keep: []string{"req.query.name"}, gone: []string{"partner.com"}},
		"host after an escaped quote":       {file: "a.js", text: `x = "a\" api.partner.com"; y = req.query.name`, keep: []string{"req.query.name"}, gone: []string{"partner.com"}},
		"host in an address":                {file: "a.go", text: `get("https://api.partner.com/x", req.data)`, keep: []string{"req.data"}, gone: []string{"partner.com"}},
		"host in a comment":                 {file: "a.js", text: "x = req.query.name // ask api.partner.com\n/* or\n partner.org */", keep: []string{"req.query.name"}, gone: []string{"partner.com", "partner.org"}},
		"host in a python comment":          {file: "a.py", text: "x = req.data # partner.com", keep: []string{"req.data"}, gone: []string{"partner.com"}},
		"host in a multi-line string":       {file: "a.py", text: "q = \"\"\"\nhost partner.com\n\"\"\"\nx = req.data", keep: []string{"req.data"}, gone: []string{"partner.com"}},
		"host in a template":                {file: "a.js", text: "q = `\nhost partner.com\n`\nx = req.data", keep: []string{"req.data"}, gone: []string{"partner.com"}},
		"host in the text under a function": {file: "a.py", text: "def f():\n    \"\"\"Asks\n    partner.com\"\"\"\n    return req.data", keep: []string{"req.data"}, gone: []string{"partner.com"}},
		"address of a machine":              {file: "a.js", text: "x = req.data; y = 10.1.2.3", keep: []string{"req.data"}, gone: []string{"10.1.2.3"}},
		"e-mail in a comment":               {file: "a.js", text: "x = req.data // jo@partner.com", keep: []string{"req.data"}, gone: []string{"jo@", "partner.com"}},

		"YAML":                        {file: "a.yaml", text: "host: api.partner.com", same: true, gone: []string{"partner.com"}},
		"environment file":            {file: ".env", text: "HOST=api.partner.com", same: true, gone: []string{"partner.com"}},
		"no file":                     {text: "x = req.query.name", same: true, gone: []string{"query.name"}},
		"PHP":                         {file: "a.php", text: "$x = api.partner.com;", same: true, gone: []string{"partner.com"}},
		"began in a comment":          {file: "a.js", text: "see partner.com */\nx = req.query.name", same: true, gone: []string{"partner.com"}},
		"began in a comment of stars": {file: "a.java", text: " * see: partner.com\n * more", same: true, gone: []string{"partner.com"}},
		"began in a string":           {file: "a.py", text: "partner.com\n\"\"\"\nx = 1\ny = \"\"\"b\"\"\"", same: true, gone: []string{"partner.com"}},
		"sentence without marks":      {file: "a.py", text: "Ask the team at: partner.com", same: true, gone: []string{"partner.com"}},
		"words beside the name":       {file: "a.py", text: "visit partner.com today", same: true, gone: []string{"partner.com"}},
		"string without an end":       {file: "a.js", text: "x = 'abc\ny = api.partner.com", same: true, gone: []string{"partner.com"}},
		"comment without an end":      {file: "a.js", text: "x = req.data /* abc\n api.partner.com", same: true, gone: []string{"partner.com"}},
		"pattern with a quote":        {file: "a.js", text: "x = /\"/.test(y); z = \"api.partner.com\"", same: true, gone: []string{"partner.com"}},
		"markup":                      {file: "a.jsx", text: "return <p>partner.com</p>", same: true, gone: []string{"partner.com"}},
		"markup without its end":      {file: "a.js", text: "  <p className=\"x\">partner.com", same: true, gone: []string{"partner.com"}},
		"verbatim string":             {file: "a.cs", text: "x = @\"c:\\\"; y = \"api.partner.com\";", same: true, gone: []string{"partner.com"}},
		"here document":               {file: "a.rb", text: "x = <<~EOS\n partner.com\nEOS", same: true, gone: []string{"partner.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			m := codeMasker(t, tc.text, tc.file, own, "payroll.app", "vault9")
			got := m.MaskCode(tc.text, tc.file)
			for _, k := range tc.keep {
				if !strings.Contains(got, k) {
					t.Errorf("%q is gone: %s", k, got)
				}
			}
			for _, g := range tc.gone {
				if strings.Contains(got, g) {
					t.Errorf("%q is left: %s", g, got)
				}
			}
			if back, _ := m.Unmasker().Unmask(got); back != tc.text {
				t.Errorf("not turned back: %s", back)
			}
			if tc.same && got != m.MaskStrict(tc.text) {
				t.Errorf("not masked like other text: %s", got)
			}
		})
	}
}

// What nobody looked up is masked, and the text of the next field too.
func TestMaskCode_OnlyWhatWasLookedUp(t *testing.T) {
	m := newMasker(t, FullPolicy())
	if got := m.MaskCode("x = req.query.name", "a.js"); strings.Contains(got, "query.name") {
		t.Errorf("not looked up, but readable: %s", got)
	}
	m.CheckedNames(CodeNames("x = req.query.name", "a.js"), nil)
	if got := m.MaskCode("x = req.query.name + req.body.name", "a.js"); !strings.Contains(got, "req.query.name") || strings.Contains(got, "body.name") {
		t.Errorf("got %s", got)
	}
	if got := m.MaskStrict("x = req.query.name"); strings.Contains(got, "query.name") {
		t.Errorf("a text that is no code is readable: %s", got)
	}
}

func TestMask_CookieKeepsNameAndFlags(t *testing.T) {
	const v = "v4lue-made-up"
	for name, tc := range map[string]struct{ in, want string }{
		"set":            {"Set-Cookie: sid=" + v + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60", `^Set-Cookie: sid=SECRET_1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60$`},
		"date":           {"Set-Cookie: sid=" + v + "; Expires=Wed, 21 Oct 2026 07:28:00 GMT", `; Expires=Wed, 21 Oct 2026 07:28:00 GMT$`},
		"sent":           {"Cookie: sid=" + v + "; theme=" + v, `^Cookie: sid=SECRET_1; theme=SECRET_2$`},
		"domain":         {"Set-Cookie: sid=" + v + "; Domain=.shop.example.com; Secure", `^Set-Cookie: sid=SECRET_1; Domain=\.shop\.DOMAIN_[A-Z2-7]{6}; Secure$`},
		"domain no host": {"Set-Cookie: sid=" + v + "; Domain=" + v + " x", `; Domain=SECRET_2$`},
		"no name":        {"Set-Cookie: " + v + "; Secure", `^Set-Cookie: SECRET_1; Secure$`},
		"unknown part":   {"Set-Cookie: sid=1; note=" + v + "; Path=/u/123456/" + v, `^Set-Cookie: sid=SECRET_1; SECRET_2; SECRET_3$`},
		"flag with text": {"Set-Cookie: sid=1; Secure=" + v, `; SECRET_2$`},
		"code in a name": {"Set-Cookie: in_0123456789abcdef0123=" + v + "; Secure", `^Set-Cookie: SECRET_1; Secure$`},
		"two in one":     {"Set-Cookie: a=1; Path=/, b=" + v + "; Secure", `^Set-Cookie: a=SECRET_1; SECRET_2; Secure$`},
		"quoted":         {`{"Set-Cookie": "sid=` + v + `; HttpOnly"}`, `^\{"Set-Cookie": "sid=SECRET_1; HttpOnly"\}$`},
		"taken out before": {"Set-Cookie: sid=[removed: token, alg HS256, claims iat sub and 1 more, no expiry]; Secure",
			`^Set-Cookie: sid=\[removed: token, alg HS256, claims iat sub and 1 more, no expiry\]; Secure$`},
		"not the cleaner's words": {"Set-Cookie: sid=[removed: " + v + "]; Secure", `^Set-Cookie: sid=SECRET_1; Secure$`},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMasker(t, FullPolicy())
			got := m.MaskText(tc.in)
			if !regexp.MustCompile(tc.want).MatchString(got) || strings.Contains(got, v) || strings.Contains(got, "example.com") {
				t.Errorf("got %s", got)
			}
		})
	}
}

func TestMaskPackage_AVersionIsNoAddress(t *testing.T) {
	m := newMasker(t, FullPolicy())
	in := "Package: rack 10.9.8.7 (gem)\nInstalled version: 2.2.8.1\nFixed in: 2.2.8.2, 3.0.9.1\nAffected: before 2.2.8.2\nDependency: through 10.9.8.7"
	got := m.MaskPackage(in)
	if strings.Contains(got, "10.9.8.7") || !strings.Contains(got, "Installed version: 2.2.8.1\nFixed in: 2.2.8.2, 3.0.9.1\nAffected: before 2.2.8.2\n") {
		t.Errorf("got %s", got)
	}
	if got := m.MaskText(in); strings.Contains(got, "2.2.8.1") {
		t.Errorf("an address in another field is readable: %s", got)
	}
}

func TestMask_ProtocolBannerIsNoTicket(t *testing.T) {
	m := newMasker(t, FullPolicy())
	got := m.MaskText("Banner: SSH-2.0-OpenSSH_7.4, SSH-1.99; see SSH-2 and SEC-142 and SEC-2.0")
	if !strings.HasPrefix(got, "Banner: SSH-2.0-OpenSSH_7.4, SSH-1.99; see TICKET_") || strings.Contains(got, "SEC-") {
		t.Errorf("got %s", got)
	}
}

// Not every asset name is stored in small letters.
func TestMaskCode_NameWithCapitals(t *testing.T) {
	const code = "run(Globex.Billing.app)"
	names := CodeNames(code, "a.py")
	if !slices.Contains(names, "Globex.Billing") || !slices.Contains(names, "globex.billing") {
		t.Fatalf("names %v", names)
	}
	m := codeMasker(t, code, "a.py", "Globex.Billing")
	if got := m.MaskCode(code, "a.py"); strings.Contains(got, "Billing.app") {
		t.Errorf("got %s", got)
	}
}

// A file is no host, although its ending looks like a country.
func TestMask_AFileIsNoHost(t *testing.T) {
	const text = "src/shop/OrderDao.java:12"
	if got := newMasker(t, FullPolicy()).MaskText(text); got != text {
		t.Errorf("got %q", got)
	}
}
