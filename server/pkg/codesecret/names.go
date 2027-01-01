//nolint:goconst // tables of words
package codesecret

import (
	"regexp"
	"strings"
)

// shownName are more names of a credential than credentialName knows: short
// names, keys of a cipher, and a name that goes on after the word
// ("DB_PASSWORD_PROD"). Only what is shown is read with them.
var shownName = regexp.MustCompile(`(?i)(?:^|[._\-])(?:` +
	`(?:pass|passwd|password|passphrase|pwd|pw|psw|pswd|passwrd|passcode|secret|token|credentials?|apikey|` +
	`(?:api|access|secret|private|auth|account|shared|master|signing|signature|encryption|encrypt|decryption|decrypt|app|jwt|hmac|aes|des|crypto|cipher|session)[._\-]?key)` +
	`(?:[_\-]?(?:value|val|default|prod|production|dev|development|test|testing|staging|stage|uat|qa|live|str|string|plain|plaintext|raw|old|new|tmp|temp|` +
	`bytes|encoded|enc|hash|hashed|b64|base64|admin|root|db|[0-9]{1,2})){0,2}` +
	`|store[_\-]?pass|key[_\-]?pass|iv|init[_\-]?vector|salt|pepper)$`)

// passThrough are names that stand for the value they are next to
// (password.value, token.trim()).
var passThrough = wordSet("value text trim strip tostring string str toarray tochararray getbytes encode decode tolowercase touppercase lower upper " +
	"unwrap expect as_str as_bytes as_ref to_string to_owned clone get chomp")

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(s) {
		m[w] = true
	}
	return m
}

// isShownName reports a name whose value is hidden when it is shown. name may
// be a path (user.password, $this->password).
func isShownName(name string) bool {
	name = strings.TrimLeft(name, "-$@:&*!")
	if name == "" || len(name) > 128 || existingSecret.MatchString(name) {
		return false
	}
	if !hintedShown(lowered(name)) {
		return false
	}
	return shownName.MatchString(camelBorder.ReplaceAllString(name, "${1}_${2}"))
}

// hintedShown is hinted for isShownName.
func hintedShown(lower string) bool {
	return hinted(lower) || strings.Contains(lower, "pw") || strings.Contains(lower, "psw") || strings.Contains(lower, "iv") ||
		strings.Contains(lower, "vector") || strings.Contains(lower, "salt") || strings.Contains(lower, "pepper")
}

// isHeaderName reports a header that carries a credential.
func isHeaderName(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	}
	return false
}

// isCookie reports the name of a header or a property that holds cookies.
func isCookie(name string) bool {
	_, last := lastPart(name)
	last = strings.ToLower(last)
	return last == "cookie" || last == "set-cookie"
}

// A call known to take a credential, and the arguments that are one. The name is
// the last part of the function's in lower case; on narrows it to a receiver
// that holds one of the words.
type credentialCall struct {
	on   []string
	args []int
	min  int // arguments the call must have
}

var credentialCalls = map[string][]credentialCall{
	// User and password by position.
	"getconnection":                       {{args: []int{2}}},
	"drivermanagerdatasource":             {{args: []int{2}}},
	"connect":                             {{args: []int{2}, min: 3}},
	"mysql_connect":                       {{args: []int{2}}},
	"mysql_pconnect":                      {{args: []int{2}}},
	"mysqli_connect":                      {{args: []int{2}}},
	"mysqli_real_connect":                 {{args: []int{3}}},
	"mysql_real_connect":                  {{args: []int{3}}},
	"real_connect":                        {{args: []int{2}}},
	"mysqli":                              {{args: []int{2}}},
	"pdo":                                 {{args: []int{2}}},
	"oci_connect":                         {{args: []int{1}}},
	"login":                               {{args: []int{1}}},
	"logon":                               {{args: []int{1}}},
	"signin":                              {{args: []int{1}}},
	"sign_in":                             {{args: []int{1}}},
	"log_in":                              {{args: []int{1}}},
	"authenticate":                        {{args: []int{1}}},
	"auth":                                {{args: []int{1}}},
	"ftp_login":                           {{args: []int{2}}},
	"ldap_bind":                           {{args: []int{2}}},
	"simple_bind_s":                       {{args: []int{1}}},
	"bind":                                {{on: []string{"ldap"}, args: []int{1}}},
	"basic":                               {{on: []string{"credential", "auth"}, args: []int{1}}},
	"basicauth":                           {{args: []int{1}}},
	"basic_auth":                          {{args: []int{1}}},
	"setbasicauth":                        {{args: []int{1}}},
	"httpbasicauth":                       {{args: []int{1}}},
	"httpdigestauth":                      {{args: []int{1}}},
	"networkcredential":                   {{args: []int{1}}},
	"usernamepasswordcredential":          {{args: []int{1}}},
	"usernamepasswordcredentials":         {{args: []int{1}}},
	"usernamepasswordtoken":               {{args: []int{1}}},
	"usernamepasswordauthenticationtoken": {{args: []int{1}}},
	"passwordauthentication":              {{args: []int{1}}},
	"basicawscredentials":                 {{args: []int{0, 1}}},
	"newstaticcredentials":                {{args: []int{0, 1, 2}}},
	"userpassword":                        {{on: []string{"url"}, args: []int{1}}},
	"plainauth":                           {{args: []int{2}}},

	// Keys of a signature.
	"sign":                 {{on: []string{"jwt"}, args: []int{1}}},
	"verify":               {{on: []string{"jwt"}, args: []int{1}}},
	"encode":               {{on: []string{"jwt"}, args: []int{1}}},
	"decode":               {{on: []string{"jwt"}, args: []int{1}}},
	"signwith":             {{args: []int{0, 1}}},
	"signedstring":         {{args: []int{0}}},
	"createhmac":           {{args: []int{1}}},
	"hash_hmac":            {{args: []int{2}}},
	"hmacsha1":             {{args: []int{0}}},
	"hmacsha256":           {{args: []int{0}}},
	"hmacsha512":           {{args: []int{0}}},
	"hmacsha256hex":        {{args: []int{0}}},
	"hmac256":              {{args: []int{0}}},
	"hmac384":              {{args: []int{0}}},
	"hmac512":              {{args: []int{0}}},
	"symmetricsecuritykey": {{args: []int{0}}},

	// Keys of a cipher, and what a key is made from.
	"new": {
		{on: []string{"aes", "des", "des3", "arc4", "blowfish", "chacha20"}, args: []int{0, 2}},
		{on: []string{"hmac"}, args: []int{0, 1}},
		{on: []string{"pkey"}, args: []int{1}},
	},
	"askey":                  {{on: []string{"jwk"}, args: []int{0}}},
	"to_pem":                 {{args: []int{1}}},
	"export":                 {{on: []string{"key", "rsa"}, args: []int{1}}},
	"secretkeyspec":          {{args: []int{0}}},
	"ivparameterspec":        {{args: []int{0}}},
	"pbekeyspec":             {{args: []int{0, 1}}},
	"deskeyspec":             {{args: []int{0}}},
	"newcipher":              {{args: []int{0}}},
	"fernet":                 {{args: []int{0}}},
	"openssl_encrypt":        {{args: []int{2, 4}}},
	"openssl_decrypt":        {{args: []int{2, 4}}},
	"createcipheriv":         {{args: []int{1, 2}}},
	"createdecipheriv":       {{args: []int{1, 2}}},
	"createcipher":           {{args: []int{1}}},
	"createdecipher":         {{args: []int{1}}},
	"encrypt":                {{on: []string{"aes", "des", "rc4"}, args: []int{1}}},
	"decrypt":                {{on: []string{"aes", "des", "rc4"}, args: []int{1}}},
	"pbkdf2":                 {{args: []int{0, 1}}},
	"pbkdf2sync":             {{args: []int{0, 1}}},
	"pbkdf2_hmac":            {{args: []int{1, 2}}},
	"scryptsync":             {{args: []int{0, 1}}},
	"hashpw":                 {{args: []int{0}}},
	"checkpw":                {{args: []int{0}}},
	"password_hash":          {{args: []int{0}}},
	"password_verify":        {{args: []int{0}}},
	"make_password":          {{args: []int{0}}},
	"check_password":         {{args: []int{0}}},
	"generatefrompassword":   {{args: []int{0}}},
	"comparehashandpassword": {{args: []int{1}}},
	"hash":                   {{on: []string{"bcrypt", "argon2"}, args: []int{0}}},
	"hashsync":               {{on: []string{"bcrypt"}, args: []int{0}}},
	"compare":                {{on: []string{"bcrypt"}, args: []int{0}}},
	"comparesync":            {{on: []string{"bcrypt"}, args: []int{0}}},
}

// callHints are words of which one is in every text with a call, a command or a
// statement of the lists here.
var callHints = []string{"connect", "drivermanager", "mysql", "pdo", "login", "logon", "signin", "sign_in", "log_in", "auth", "bind", "crede",
	"jwt", "sign", "hmac", "keyspec", "aes", "des", "arc4", "blowfish", "chacha20", "cipher", "fernet", "crypt", "pbk", "pbe", "parameterspec",
	"identified", "curl", "redis-cli", "@", "pkey", "_pem", "jwk", "sk-", "hf_", "aiza", "p8e-", "bearer", "basic", "cookie"}

func (c credentialCall) fits(receiver string, arg, count int) bool {
	if count < c.min {
		return false
	}
	on := len(c.on) == 0
	for _, w := range c.on {
		on = on || strings.Contains(receiver, w)
	}
	if !on {
		return false
	}
	for _, a := range c.args {
		if a == arg {
			return true
		}
	}
	return false
}

// takesName are the calls whose argument after a name is that name's value:
// put("password", "x"), getenv("DB_PASSWORD", "x").
var takesName = wordSet("get getenv getorelse getordefault getproperty getstring getstr getvalue getattr put putstring set setitem setproperty setdefault " +
	"setenv putenv setattribute setstring setparameter setvalue add addheader setheader header headers append setrequestheader define string stringvar env config " +
	"property param parameter addparameter queryparam withenv option of entry bind addproperty withproperty insert update setconfig fetch lookup var_or env_or")

// lookups are the calls whose last argument is used when they find nothing.
var lookups = wordSet("get getenv getorelse getordefault getproperty getstring getstr getvalue env config fetch lookup var_or env_or " +
	"environ_get getenvordefault get_env getconfig dig option")

// comparing are the calls that compare two values.
var comparing = wordSet("equals equalsignorecase equal eq compareto contentequals strcmp strncmp strcasecmp memcmp bcmp hash_equals compare " +
	"constant_time_compare constanttimecompare compare_digest timingsafeequal safe_compare secure_compare isequal assertequals assert_equal " +
	"fixedtimeequals isequaltostring")

// wrapping are the calls that give their argument back in another form.
var wrapping = wordSet("byte bytes bytearray string str char buffer from some ok box quote escape securestring tochararray getbytes encode decode " +
	"b64decode b64encode atob btoa base64_decode base64_encode decodestring frombase64string fromhex unhexlify hex2bin md5 sha1 sha256 sha512 crypt " +
	"trim strip of valueof parse nonnull requirenonnull ofnullable utf8 literal tostring cstr secret secretstr secretvalue unsafeplaintext plaintext parseraw")

// setting are what may stand before the name of a credential in the name of a
// function that is given one (setPassword, with_token).
var setting = regexp.MustCompile(`(?i)^(?:set|with|use|add|put|update|change|check|verify|validate|hash|encrypt|encode|compare|init|provide|assign)[_\-]?$`)

// takesCredential reports a function named after the credential it is given.
func takesCredential(fn string) bool {
	s := camelBorder.ReplaceAllString(strings.TrimLeft(fn, "$@"), "${1}_${2}")
	if !isShownName(s) {
		return false
	}
	switch strings.ToLower(s) {
	case "token", "secret", "credential", "credentials":
		return false // a lookup by name
	}
	m := givenName.FindStringIndex(s)
	return len(m) == 2 && (m[0] == 0 || setting.MatchString(s[:m[0]]))
}

// givenName is the credential's own part of such a name.
var givenName = regexp.MustCompile(`(?i)(?:(?:db|user|admin|client|proxy|bearer|auth|access|api|refresh|signing|secret|private|encryption|shared|aes|jwt|hmac|` +
	`account|master|key[_\-]?store|trust[_\-]?store|user[_\-]?name[_\-]?and|new|plain|raw|app)[_\-]?)*` +
	`(?:pass|passwd|password|passphrase|pwd|pw|secret|token|credentials?|key|store[_\-]?pass|key[_\-]?pass|iv|salt)$`)
