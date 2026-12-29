package findingdetails

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
)

// R13: the ways a report states a password. quoted is a value with spaces.
func TestClean_PasswordsAsReportsStateThem(t *testing.T) {
	const quoted = "made up words 2026!"
	v := madeUp
	for _, text := range []string{
		"Password is " + v,
		"PASSWORD IS " + v,
		"The admin password: " + v + ", use it with care",
		"mật khẩu là " + v,
		"mk " + v,
		"pass=" + v,
		// Words between the name and the value.
		"Mật khẩu quản trị là " + v,
		"Mật khẩu của tài khoản admin: " + v,
		"Password for root is " + v,
		"password (admin): " + v,
		"mật khẩu mặc định " + v,
		"default password " + v,
		"default password X9-made-up",
		"user admin password " + v,
		"Password for root is madeupword",
		// A change.
		"password changed to " + v,
		"password was set to " + v,
		"reset the password to " + v,
		"the password was reset to madeupword",
		"đã đổi mật khẩu thành " + v,
		"password -> " + v,
		// A quoted value.
		`Mật khẩu: "` + quoted + `"`,
		`the password is "` + quoted + `"`,
		"Password: '" + quoted + "'",
		"the password is “" + quoted + "”",
		// Markdown.
		"**Password:** " + v,
		"**Password** is " + v,
		"`password`: " + v,
		"__Mật khẩu__: " + v,
		"- **Mật khẩu quản trị:** `" + v + "`",
		"| password | " + v + " |",
		"| Mật khẩu | " + v + " |",
		"mat khau la " + v,
	} {
		got := clean(text)
		if strings.Contains(got, v) || strings.Contains(got, "X9-made-up") || strings.Contains(got, "madeupword") || strings.Contains(got, "words 2026") {
			t.Errorf("the value is left: %q -> %q", text, got)
		}
		if again := clean(got); again != got {
			t.Errorf("changed again: %q, %q", got, again)
		}
	}
}

// Known limits: no password word stands with the value. Change this list when a
// rule is added.
func TestClean_PasswordFormsThatStay(t *testing.T) {
	for _, text := range []string{
		"log in with admin / " + madeUp,
		"credentials: admin / " + madeUp,
		"admin:" + madeUp,
		"PIN is 483920",
		"Mã PIN: 483920",
		"token is " + madeUp,
		"pass word: " + madeUp,
	} {
		if got := clean(text); got != text {
			t.Logf("no longer a limit: %q -> %q", text, got)
		}
	}
}

func TestClean_KeepsReportsAboutPasswords(t *testing.T) {
	for _, text := range []string{
		"The password is required for this step.",
		"Mật khẩu phải dài ít nhất 12 ký tự.",
		"Change the password after the test.",
		"pass the value to the function",
		"Password policy of the application is weak.",
		"Mật khẩu của người dùng là bắt buộc.",
		"The password field is missing the autocomplete attribute.",
		"Passwords are stored with MD5 and without salt.",
		"Password hashing uses SHA256 without salt.",
		"Password storage: MD5 without salt.",
		"The password reset link is sent by email.",
		"If you forget your password, the administrator is notified.",
		"Set the password to a long and random value.",
		"Reset the password to default settings is not recommended.",
		"Password policy: minimum 12 characters.",
		"| password | username |",
		"The login form sends the password over HTTP to the server.",
		"See CVE-2024-12345 about password handling in version 2.4.1.",
		"The default password was not changed.",
		"Mật khẩu được lưu dưới dạng văn bản thuần.",
		"Đổi mật khẩu thành một chuỗi dài hơn.",
		"Mật khẩu mặc định chưa được thay đổi.",
		"Chính sách mật khẩu của hệ thống là yếu.",
		"Password-protected archives are not scanned.",
		"The password parameter is vulnerable to SQL injection.",
		"A weak password allows access to the admin panel.",
		"Password autocomplete is enabled on the login page.",
		"Người dùng nên đặt mật khẩu mạnh cho tài khoản quản trị.",
		"The password. It is MadeUp2024 the product name.",
	} {
		if got := clean(text); got != text {
			t.Errorf("changed:\n%q\n%q", text, got)
		}
	}
}

// A comment is written by whoever wants to: a long hostile one is done at once.
func TestMaskSpoken_LongHostileText(t *testing.T) {
	for _, piece := range []string{"password is ", "password:", "password \"", "mật khẩu ", "pass\t", "mk = [", "password " + strings.Repeat(" ", 200)} {
		text := strings.Repeat(piece, 200_000/len(piece))
		start := time.Now()
		aievidence.MaskSpoken(text)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%.20q took %v", piece, took)
		}
	}
}
