package findingdetails

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// madeUp is the password no text may keep.
const madeUp = "Zx9-made-up-Value-77"

// R13: a password written in words goes, in every text a person or a scanner wrote.
func TestClean_PasswordsInWords(t *testing.T) {
	for _, text := range []string{
		"Password is " + madeUp,
		"The password was " + madeUp + ".",
		"passwd is " + madeUp,
		"passcode is " + madeUp,
		"the passphrase is " + madeUp,
		"password of " + madeUp,
		"Mật khẩu: " + madeUp,
		"mat khau: " + madeUp,
		"mật khẩu là " + madeUp,
		"contraseña es " + madeUp,
		"mot de passe est " + madeUp,
		"Passwort ist " + madeUp,
		"Password is madeupword",
		"Mật khẩu là: " + madeUp,
		"Password is: " + madeUp,
		"mật khẩu " + madeUp,
		"mk: " + madeUp,
		"MK : " + madeUp,
		"login admin, pass " + madeUp,
		"pwd " + madeUp,
		"pass: " + madeUp,
		"Password is\n" + madeUp,
		"Mật khẩu:\n\n" + madeUp,
		"Password is **" + madeUp + "**",
		"Password is `" + madeUp + "`",
		"Mật khẩu: **" + madeUp + "**",
	} {
		got := clean(text)
		if strings.Contains(got, madeUp) || strings.Contains(got, "madeupword") {
			t.Errorf("the value is left: %q", got)
		}
		if again := clean(got); again != got {
			t.Errorf("changed again: %q, %q", got, again)
		}
	}
}

// Ordinary advice stays whole.
func TestClean_KeepsAdviceAboutPasswords(t *testing.T) {
	for _, text := range []string{
		"A password is required.",
		"The password is not checked, the password is too short.",
		"Enforce the password policy.",
		"Mật khẩu yếu.",
		"Đổi mật khẩu người dùng, mật khẩu là bắt buộc.",
		"Use the reset password page.",
		"The application uses a weak password hashing algorithm (MD5), so passwords can be recovered.",
		"An attacker can obtain the password of the administrator.",
		"An attacker can pass crafted arguments or pass a value to the function.",
		"The pwd command prints the directory; pwd /home/build2 is shown.",
		"No file named ../../etc/passwd was found.",
		"def run():\n    pass\n\nresult_1 = run()",
	} {
		if got := clean(text); got != text {
			t.Errorf("changed:\n%q\n%q", text, got)
		}
	}
}

// The description, the advice, the closing note and the comments are cleaned.
func TestRead_PasswordsInWordsDoNotLeave(t *testing.T) {
	said := "Mật khẩu: " + madeUp + " / Password is " + madeUp
	b := &builder{}
	b.comments(vulnerability.NewestComments{Total: 1, Notes: []vulnerability.CommentNote{{AuthorID: shared.NewID(), Content: said}}})
	if len(b.d.Comments) != 1 || strings.Contains(b.d.Comments[0].Content, madeUp) {
		t.Errorf("comment: %+v", b.d.Comments)
	}
	if got := b.prose("description", said); strings.Contains(got, madeUp) {
		t.Errorf("prose: %q", got)
	}
	if got, _ := CleanProse(finding(t, vulnerability.FindingSourceDAST), said); strings.Contains(got, madeUp) {
		t.Errorf("written text: %q", got)
	}
}
