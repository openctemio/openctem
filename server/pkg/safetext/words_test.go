package safetext

import (
	"strings"
	"testing"
)

// The values that a sentence quotes from code. What stands between « and » is
// made up and hidden; the sentence stays.
func TestRedactSecrets_QuotedCode(t *testing.T) {
	for _, form := range []string{
		`The call login("app", "«Winter-Rain-26»") has a fixed password.`,
		`setPassword("«sunflower»") is called with a literal.`,
		`It calls os.getenv("DB_PASSWORD", "«sunflower»").`,
		`Found jwt.sign(data, '«sunflower»') in two places.`,
		`Found if (password == "«sunflower»") in the sign-in code.`,
		`Runs mysql -u app -p«sunflower9» shop on start.`,
		`The string "Server=db;Uid=app;Pwd=«sunflower»" holds a password.`,
		`Uses app:«sunflower»@tcp(db:3306)/shop.`,
	} {
		in := strings.NewReplacer("«", "", "»", "").Replace(form)
		before, rest, _ := strings.Cut(form, "«")
		_, after, _ := strings.Cut(rest, "»")
		want := before + RedactionPlaceholder + after
		got := RedactSecrets(in)
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
		if again := RedactSecrets(got); again != got {
			t.Errorf("a second pass changed it: %s", again)
		}
	}
}

func TestRedactSecrets_PlainWords(t *testing.T) {
	for _, text := range []string{
		"The password is compared without a fixed time.",
		`Replace strcmp(password, input) with hash_equals().`,
		`role == "admin" is checked in the browser only.`,
		`Call setName("x") after login("app", password).`,
		"Use a password of 12 characters or more.",
		`The cookie "session" has no Secure flag.`,
		`Set the header "Authorization" on each request.`,
		`The key "user_id" is read from the query.`,
		`Read the password with os.getenv("DB_PASSWORD").`,
		"Đặt lại mật khẩu cho người dùng này.",
		"Tokens are kept in localStorage.",
		"CVE-2024-3094: the password check of the library can be passed.",
	} {
		if got := RedactSecrets(text); got != text {
			t.Errorf("%s\n got %s", text, got)
		}
	}
}

// A stored text loses only the well-known forms, never more than what is shown.
func TestRedactReceived_HidesNoMoreThanShown(t *testing.T) {
	const quoted = `The call login("app", "sunflower") has a fixed password.`
	if got := RedactReceived(quoted); got != quoted {
		t.Errorf("stored text lost a value: %s", got)
	}
	for _, c := range secretCases(t) {
		once := RedactReceived(c.In)
		c.check(t, once)
		if RedactSecrets(once) != RedactSecrets(c.In) {
			t.Errorf("%s: shown differs after storing:\n%q\n%q", c.Name, RedactSecrets(once), RedactSecrets(c.In))
		}
	}
}
