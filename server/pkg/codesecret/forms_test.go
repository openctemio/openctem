package codesecret

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

// codeForms are the forms in which source code and configuration write a
// credential. The value stands between « and »; it is made up. What stands
// around it must stay.
var codeForms = []struct{ name, file, line string }{
	// Arguments of a call.
	{"positional argument, Java", "src/Db.java", `Connection c = DriverManager.getConnection(url, "app", "«Winter-Sun-42»");`},
	{"positional argument, word", "src/Db.java", `Connection c = DriverManager.getConnection(url, "app", "«sunflower»");`},
	{"positional argument, Python", "app/db.py", `db = MySQLdb.connect("localhost", "app", "«sunflower»", "shop")`},
	{"positional argument, PHP", "src/db.php", `$db = mysqli_connect("localhost", "app", "«sunflower»", "shop");`},
	{"positional argument, PDO", "src/db.php", `$db = new PDO($dsn, 'app', '«sunflower»');`},
	{"positional argument, new mysqli", "src/db.php", `$db = new mysqli('localhost', 'app', '«sunflower»', 'shop');`},
	{"positional argument, login", "src/auth.ts", `await login("app", "«sunflower»");`},
	{"positional argument, mail", "app/mail.py", `server.login("app", '«sunflower»')`},
	{"positional argument, FTP", "src/Ftp.java", `client.login("app", "«sunflower»");`},
	{"positional argument, basic auth", "app/call.py", `r = requests.get(url, auth=("app", "«sunflower»"))`},
	{"positional argument, basic auth object", "app/call.py", `auth = HTTPBasicAuth("app", "«sunflower»")`},
	{"positional argument, SetBasicAuth", "call.go", `req.SetBasicAuth("app", "«sunflower»")`},
	{"positional argument, network credential", "Net.cs", `var c = new NetworkCredential("app", "«sunflower»");`},
	{"setter", "src/Db.java", `ds.setPassword("«sunflower»");`},
	{"setter, short", "src/Db.java", `ds.setPassword("«abc»");`},
	{"setter, token", "src/Api.kt", `client.setToken("«sunflower-9»")`},
	{"setter, snake case", "app/user.py", `user.set_password("«sunflower»")`},
	{"builder", "src/Db.java", `.password("«sunflower»")`},
	{"builder, withPassword", "src/Db.java", `.withPassword("«sunflower»")`},
	{"builder, signing key", "src/Jwt.java", `.setSigningKey("«sunflower»")`},
	{"builder, signWith", "src/Jwt.java", `.signWith(SignatureAlgorithm.HS256, "«sunflower»")`},
	{"builder, users", "src/Security.java", `auth.inMemoryAuthentication().withUser("app").password("{noop}«sunflower»").roles("USER");`},
	{"JWT sign", "src/jwt.js", `const t = jwt.sign({ id: user.id }, "«sunflower»", { expiresIn: "1h" });`},
	{"JWT verify", "src/jwt.js", `jwt.verify(raw, '«sunflower»')`},
	{"JWT encode", "app/jwt.py", `jwt.encode(payload, "«sunflower»", algorithm="HS256")`},
	{"HMAC key", "src/sign.js", `crypto.createHmac("sha256", "«sunflower»").update(body)`},
	{"HMAC key, Go", "sign.go", `mac := hmac.New(sha256.New, []byte("«sunflower»"))`},
	{"HMAC key, Python", "app/sign.py", `sig = hmac.new(b"«sunflower»", body, hashlib.sha256)`},
	{"cipher key", "src/Aes.java", `SecretKeySpec k = new SecretKeySpec("«0123456789abcdef»".getBytes(), "AES");`},
	{"cipher IV", "src/Aes.java", `IvParameterSpec iv = new IvParameterSpec("«fedcba9876543210»".getBytes());`},
	{"cipher key, Python", "app/aes.py", `c = AES.new(b"«0123456789abcdef»", AES.MODE_ECB)`},
	{"cipher key, PHP", "src/aes.php", `openssl_encrypt($data, 'aes-128-cbc', '«0123456789abcdef»', 0, $iv)`},
	{"cipher key, Node", "src/aes.js", `crypto.createCipheriv("aes-128-cbc", "«0123456789abcdef»", iv)`},
	{"Basic header", "src/call.js", `headers: { Authorization: "Basic «YXBwOnN1bmZsb3dlcg==»" }`},
	{"Bearer header", "src/call.js", `headers.set("Authorization", "Bearer «9fK2xLq7RzT4mWv8»");`},
	{"header by name", "src/Api.java", `req.addHeader("X-Api-Key", "«sunflower-9»");`},
	{"map put", "src/Conf.java", `props.put("password", "«sunflower»");`},
	{"setProperty", "src/Conf.java", `props.setProperty("db.password", "«sunflower»");`},
	{"default of a lookup", "app/conf.py", `SECRET = os.environ.get("APP_SECRET", "«sunflower»")`},
	{"default of a lookup, getenv", "app/conf.py", `pw = os.getenv("DB_PASSWORD", "«sunflower»")`},
	{"default of a lookup by another name", "src/Db.java", `String jdbcPassword = env.getOrDefault("DB", "«sunflower»");`},
	{"default of a lookup, property", "app/conf.py", `password = os.getenv("DB", "«sunflower»")`},
	{"key object", "src/jwt.js", `JWT.verify(payload, JWK.asKey('«raz-dva-tri»'))`},
	{"key with a start", "src/ai.go", `client := openai.NewClient("«sk-1234567890abcdef»")`},
	{"key with a start, word", "src/ai.js", `const c = new InferenceClient("«hf_abcdefghijklmnopqrstuvwx1234»");`},
	{"key with a start, short", "src/ai.js", `const g = new GoogleGenerativeAI("«AIzaSyA1234567890abcdefghijklmnopqrs»");`},
	{"JWT encode without brackets", "app/jwt.rb", `token = JWT.encode payload, '«sunflower»', 'HS256'`},
	{"private key passphrase", "app/key.rb", `key = OpenSSL::PKey::RSA.new key_pem, '«sunflower»'`},
	{"private key passphrase, export", "app/key.rb", `OpenSSL::PKey::RSA.new(2048).to_pem(cipher, "«sunflower»")`},
	{"password of digits", "app/user.rb", `payload = { data: 'data', password: «902177» }`},
	{"define", "src/conf.php", `define('DB_PASSWORD', '«sunflower»');`},
	{"option of a flag", "main.go", `pw := flag.String("password", "«sunflower»", "the password")`},

	// Connection strings.
	{"Password= in a string", "Db.cs", `var s = "Server=db;Database=shop;User Id=app;Password=«sunflower»;";`},
	{"Pwd= in a string", "Db.cs", `var s = "Server=db;Uid=app;Pwd=«sunflower»";`},
	{"Password= with a space", "Web.config", `<add name="shop" connectionString="Data Source=db;User ID=app;Password=«sun flower»;Encrypt=true" />`},
	{"password= in a DSN", "db.go", `dsn := "host=db user=app password=«sunflower» dbname=shop"`},
	{"user:password@ in a DSN", "db.go", `dsn := "app:«sunflower»@tcp(db:3306)/shop"`},
	{"password in a URL", "app/db.py", `url = "postgresql://app:«sunflower»@db/shop"`},
	{"password in a JDBC URL", "src/Db.java", `String u = "jdbc:mysql://db/shop?user=app&password=«sunflower»";`},
	{"AccountKey", "Blob.cs", `var s = "AccountName=shop;AccountKey=«c3VuZmxvd2VyLXN1bmZsb3dlci1zdW5mbG93ZXI=»;EndpointSuffix=example.com";`},
	{"SharedAccessKey", "Bus.cs", `var s = "Endpoint=sb://example.com/;SharedAccessKeyName=app;SharedAccessKey=«c3VuZmxvd2VyLXN1bmZsb3dlci1zdW5mbG93ZXI=»";`},

	// Names whose credential word is not the last one, or is written otherwise.
	{"name goes on, value", "src/a.ts", `const passwordValue = "«sunflower»";`},
	{"name goes on, default", "src/A.java", `String PASSWORD_DEFAULT = "«sunflower»";`},
	{"name goes on, prod", "src/A.java", `private static final String DB_PASSWORD_PROD = "«sunflower»";`},
	{"short name", "src/a.js", `const pw = "«sunflower»";`},
	{"short name with a prefix", "app/a.py", `db_pw = "«sunflower»"`},
	{"short name, psw", "src/a.js", `let psw = '«sunflower»';`},
	{"encryption key", "app/a.py", `ENCRYPTION_KEY = "«sunflower»"`},
	{"signing key", "app/a.py", `signing_key = '«sunflower»'`},
	{"AES key", "src/A.java", `String aesKey = "«0123456789abcdef»";`},
	{"IV", "src/A.java", `String iv = "«fedcba9876543210»";`},
	{"salt", "app/a.py", `SALT = "«sunflower-9»"`},
	{"connection string name", "app/a.py", `passphrase = "«correct horse battery staple»"`},
	{"short value", "app/a.py", `password = "«abc»"`},
	{"quote inside the value", "app/a.py", `password = "«sun'flower»"`},
	{"escaped quote inside the value", "src/a.js", `password = "«sun\"flower»";`},
	{"template literal", "src/a.js", "const password = `«sunflower»`;"},
	{"raw string, C#", "A.cs", `string password = @"«sunflower»";`},
	{"bytes, Python", "app/a.py", `password = b"«sunflower»"`},
	{"raw string, Python", "app/a.py", `password = r'«sunflower»'`},
	{"bytes, Go", "a.go", `password := []byte("«sunflower»")`},
	{"constructor of a value", "src/A.java", `String password = new String("«sunflower»");`},
	{"char array", "src/A.java", `char[] password = "«sunflower»".toCharArray();`},
	{"typed, TypeScript", "src/a.ts", `private password: string = "«sunflower»";`},
	{"typed, Kotlin", "src/A.kt", `val password: String = "«sunflower»"`},
	{"typed, Rust", "src/a.rs", `const PASSWORD: &str = "«sunflower»";`},
	{"typed, Go", "a.go", `const password string = "«sunflower»"`},
	{"typed argument, Python", "app/a.py", `def connect(user: str = "app", password: str = "«sunflower»"):`},
	{"array key, PHP", "src/conf.php", `'password' => '«sunflower»',`},
	{"index, PHP", "src/conf.php", `$config['password'] = '«sunflower»';`},
	{"index, Python", "app/conf.py", `app.config["SECRET_KEY"] = "«sunflower»"`},
	{"hash rocket, Ruby", "app/conf.rb", `:password => "«sunflower»",`},
	{"concatenation", "src/a.js", `const password = "«sun-4»" + "«flower-7»";`},
	{"fallback", "src/a.js", `const secret = process.env.APP_SECRET || "«sunflower»";`},
	{"fallback, ??", "src/a.ts", `const secret = process.env.APP_SECRET ?? '«sunflower»';`},
	{"conditional", "src/a.js", `const token = prod ? load() : "«sunflower»";`},

	// Comparisons.
	{"comparison", "app/a.py", `if password == "«sunflower»":`},
	{"comparison, JavaScript", "src/a.js", `if (pass === '«sunflower»') {`},
	{"comparison, not equal", "a.go", `if password != "«sunflower»" {`},
	{"comparison, value first", "src/a.php", `if ("«sunflower»" == $password) {`},
	{"comparison, equals", "src/A.java", `if (password.equals("«sunflower»")) {`},
	{"comparison, equals, value first", "src/A.java", `if ("«sunflower»".equals(password)) {`},
	{"comparison, strcmp", "a.c", `if (strcmp(password, "«sunflower»") == 0)`},

	// Annotations and attributes.
	{"annotation", "src/A.java", `@DataSourceDefinition(name = "x", user = "app", password = "«sunflower»")`},
	{"default of an annotation", "src/A.java", `@Value("${db.password:«sunflower»}")`},
	{"attribute, C#", "A.cs", `[Setting(Password = "«sunflower»")]`},
	{"XML attribute", "conf/server.xml", `<user username="app" password="«sunflower»" roles="admin"/>`},
	{"XML property", "conf/beans.xml", `<property name="password" value="«sunflower»"/>`},
	{"XML named element", "conf/beans.xml", `<property name="password">«sunflower»</property>`},
	{"default in configuration", "application.yml", `password: ${DB_PASSWORD:«sunflower»}`},
	{"default in shell", "compose.yaml", `DB_PASSWORD: ${DB_PASSWORD:-«sunflower»}`},

	{"cookie", "src/call.js", `headers: { Cookie: "sid=«sunflower»; path=/" }`},
	{"list of passwords", "app/a.py", `if password in ["«sunflower»", "«hunter-22»"]:`},
	{"JSON in a string", "src/a.js", `const body = "{\"user\": \"app\", \"password\": \"«sunflower»\"}";`},
	{"JSON in a string, other quotes", "src/a.js", `const body = '{"user": "app", "password": "«sunflower»"}';`},
	{"SQL in a string", "src/A.java", `st.execute("SELECT 1 FROM users WHERE name = 'app' AND password = '«sunflower»'");`},
	{"option in a list", "app/a.py", `subprocess.run(["tool", "--password", "«sunflower»"])`},
	{"default of an option", "app/a.py", `parser.add_argument("--password", default="«sunflower»")`},
	{"name and value", "main.tf", `env = { name = "DB_PASSWORD", value = "«sunflower»" }`},
	{"connection string, joined", "src/A.java", `String u = "jdbc:mysql://db/shop?user=app&password=" + "«sunflower»";`},

	// SQL and commands.
	{"SQL, identified by", "init.sql", `CREATE USER app IDENTIFIED BY '«sunflower»';`},
	{"SQL, with password", "init.sql", `ALTER ROLE app WITH PASSWORD '«sunflower»';`},
	{"SQL, set password", "init.sql", `Set Password = '«sunflower»';`},
	{"SQL, password of a user", "init.sql", `SET PASSWORD FOR 'app'@'db' = PASSWORD('«sunflower»');`},
	{"SQL, behind letters that are longer in lower case", "init.sql", `-- ȺȺȺ İ` + "\n" + `ALTER USER app PASSWORD '«sunflower»';`},
	{"command, mysql", "run.sh", `mysql -u app -p«sunflower» shop`},
	{"command, sshpass", "run.sh", `sshpass -p «sunflower» ssh app@example.com`},
	{"command, curl", "run.sh", `curl -u app:«sunflower» https://example.com`},

	// Values over several lines.
	{"next line", "src/A.java", "String password =\n    \"«sunflower»\";"},
	{"next line, call", "src/A.java", "ds.setPassword(\n    \"«sunflower»\"\n);"},
	{"continued", "src/A.java", "String secret = \"«sun-4»\"\n    + \"«flower-7»\";"},
	{"triple quotes", "app/a.py", "SECRET_KEY = \"\"\"«sunflower»\"\"\""},
	{"triple quotes over lines", "app/a.py", "SECRET_KEY = \"\"\"\n«sunflower»\n\"\"\"\nx = 1"},
}

// split returns the line as written, and its values.
func splitForm(form string) (line string, parts, values []string) {
	rest := form
	for {
		before, after, found := strings.Cut(rest, "«")
		parts = append(parts, before)
		if !found {
			break
		}
		value, after, _ := strings.Cut(after, "»")
		values = append(values, value)
		rest = after
	}
	return strings.NewReplacer("«", "", "»", "").Replace(form), parts, values
}

func checkForm(t *testing.T, mask func(code, file string) string, name, file, form string) {
	t.Helper()
	line, parts, values := splitForm(form)
	got := mask(line, file)
	rest := got
	for i, v := range values {
		after, ok := strings.CutPrefix(rest, parts[i])
		if !ok {
			t.Errorf("%s: what stands around the value changed\n got %q\n was %q", name, got, line)
			return
		}
		if v != "" && (strings.HasPrefix(after, v) || len(v) > 5 && strings.Contains(got, v[len(v)-5:])) {
			t.Errorf("%s: the value is shown: %q", name, got)
			return
		}
		at := strings.Index(after, parts[i+1])
		if parts[i+1] == "" {
			at = len(after)
		}
		if at < 0 {
			t.Errorf("%s: what stands behind the value changed\n got %q\n was %q", name, got, line)
			return
		}
		rest = after[at:]
	}
	if strings.Count(got, "\n") != strings.Count(line, "\n") {
		t.Errorf("%s: line breaks changed: %q", name, got)
	}
	if again := mask(got, file); again != got {
		t.Errorf("%s: a second pass changed it: %q, then %q", name, got, again)
	}
}

// onReceipt is the way of code through the store: masked on receipt, then shown.
func onReceipt(code, file string) string {
	return Mask(Received(ctis.RedactCodeSecrets(code), file), file)
}

func TestMask_Forms(t *testing.T) {
	for _, c := range codeForms {
		t.Run(c.name, func(t *testing.T) {
			checkForm(t, Mask, "read", c.file, c.line)
			checkForm(t, onReceipt, "received", c.file, c.line)
		})
	}
}

// harmlessLines stay as they are.
var harmlessLines = []struct{ file, line string }{
	{"a.yaml", `password_min_length: 12`},
	{"src/a.ts", `const passwordMinLength = "12";`},
	{"src/A.java", `String p = getPassword();`},
	{"src/A.java", `String password = request.getParameter("password");`},
	{"src/A.java", `String password = config.get("db.password");`},
	{"app/a.py", `password = os.environ["DB_PASSWORD"]`},
	{"app/a.py", `password = os.environ.get("DB_PASSWORD")`},
	{"app/a.py", `password = os.getenv("DB_PASSWORD", "")`},
	{"app/a.py", `password = getpass.getpass("Password: ")`},
	{"app/a.py", `parser.add_argument("--password", help="the password to use")`},
	{"app/a.py", `password = models.CharField(max_length=128)`},
	{"app/a.py", `raise ValueError("password must not be empty")`},
	{"app/a.py", `if password == "":`},
	{"app/a.py", `connect(user=user, password=password)`},
	{"app/a.py", `cursor.execute("SELECT password FROM users WHERE name = '" + name + "'")`},
	{"app/a.py", `h = hashlib.md5(password.encode()).hexdigest()`},
	{"app/a.py", `h = hashlib.new("md5", password)`},
	{"app/a.py", `tokens = text.split(" ")`},
	{"app/a.py", `for token in tokens: print("token", token)`},
	{"app/a.py", `key = "user_id"`},
	{"app/a.py", `d.get("key", "value")`},
	{"app/a.py", `sorted(items, key="name")`},
	{"src/a.js", `const passwordField = "password";`},
	{"src/a.js", `const passwordInput = document.getElementById("password-input");`},
	{"src/a.js", `<input type="password" name="password" placeholder="Enter your password" />`},
	{"src/a.js", `localStorage.setItem("token", token);`},
	{"src/a.js", `localStorage.getItem("token")`},
	{"src/a.js", `const token = req.headers["x-access-token"];`},
	{"src/a.js", `const token = req.headers.authorization.split(" ")[1];`},
	{"src/a.js", `if (typeof password !== "string") {`},
	{"src/a.js", `if (token.type === "identifier") {`},
	{"src/a.js", `if (key === "Enter") {`},
	{"src/a.js", `toast.error("Wrong password", { id: "login" });`},
	{"src/a.js", `router.push("/reset-password");`},
	{"src/a.js", `app.post("/login", "rate-limit", login);`},
	{"src/a.js", `const passwordLabel = "Your password";`},
	{"src/a.js", `label={t("login.password")}`},
	{"src/a.js", `crypto.createHash("md5").update(password).digest("hex")`},
	{"src/a.js", `crypto.createHmac("sha256", key).update(body)`},
	{"src/a.js", `jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] })`},
	{"src/a.js", `const secretName = "db-credentials";`},
	{"src/a.js", `const TOKEN_URL = "https://example.com/oauth/token";`},
	{"src/a.js", `const tokenType = "Bearer";`},
	{"src/a.js", `const passwordRegex = "^[a-z]+$";`},
	{"src/a.js", `const passwordPolicy = "strong";`},
	{"src/a.js", `password: Joi.string().min(8).required(),`},
	{"src/a.js", `password: "${DB_PASSWORD}",`},
	{"web/src/messages/en.json", `"password": "Password",`},
	{"web/src/messages/en.json", `"forgotPassword": "Forgot your password?",`},
	{"web/locales/vi.json", `"token": "Mã truy cập",`},
	{"web/i18n/en.ts", `password: "Password must have 8 characters",`},
	{"package-lock.json", `"integrity": "sha512-3sxjM5ePLGEXbK4MpQ3KDbKN0IO2pfWW2J1RZ1WQ8Kq8rbyOnS1uCq3aQq3Y9Bv1ZVv0nXWJ6O3uQh0lWmJ1hA=="`},
	{"go.sum", `example.com/token v1.2.3 h1:3sxjM5ePLGEXbK4MpQ3KDbKN0IO2pfWW2J1RZ1WQ8Kq=`},
	{"a.yaml", `sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`},
	{"src/a.js", `const id = "123e4567-e89b-12d3-a456-426614174000";`},
	{"a.yaml", `secretName: app-tls`},
	{"a.yaml", `password: ${DB_PASSWORD}`},
	{"a.yaml", `password: ${DB_PASSWORD:?set it}`},
	{"a.yaml", `password: ${DB_PASSWORD:-}`},
	{"a.yaml", `secretKeyRef: {name: app, key: password}`},
	{"main.tf", `password = var.db_password`},
	{"main.tf", `password = data.vault_secret.db.data["password"]`},
	{"init.sql", `CREATE USER app IDENTIFIED BY :password;`},
	{"init.sql", `password VARCHAR(255) NOT NULL,`},
	{"init.sql", `SELECT id, password_hash FROM users WHERE token = $1`},
	{"run.sh", `mkdir -p build/secrets`},
	{"run.sh", `ssh -p 2222 app@example.com`},
	{"run.sh", `mysql -u app -p shop`},
	{"run.sh", `read -s -p "Password: " password`},
	{"run.sh", `curl -u "$USER:$PASSWORD" https://example.com`},
	{"a.go", `return fmt.Errorf("password: %w", err)`},
	{"a.go", `log.Info("token expired", "user", "app")`},
	{"a.go", `if password != confirm {`},
	{"a.go", "Password string `json:\"password\" validate:\"required\"`"},
	{"a.go", `req.SetBasicAuth(user, password)`},
	{"a.go", `req.Header.Set("Authorization", "Bearer "+token)`},
	{"a.go", `mac := hmac.New(sha256.New, key)`},
	{"src/A.java", `@Column(name = "password")`},
	{"src/A.java", `@Value("${db.password}")`},
	{"src/A.java", `Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");`},
	{"src/A.java", `KeyGenerator g = KeyGenerator.getInstance("AES");`},
	{"src/A.java", `new SecretKeySpec(key, "AES")`},
	{"src/A.java", `stmt.executeQuery("SELECT * FROM users WHERE password = '" + password + "'");`},
	{"src/A.java", `log.info("Password changed for {}", user);`},
	{"src/A.java", `conn = DriverManager.getConnection(url, user, password);`},
	{"Db.cs", `[DataType(DataType.Password)]`},
	{"Db.cs", `[Display(Name = "Password")]`},
	{"Db.cs", `var s = Configuration.GetConnectionString("Default");`},
	{"src/a.php", `$password = $_POST['password'];`},
	{"src/a.php", `if (isset($_POST["password"])) {`},
	{"src/a.php", `$pass = md5($password);`},
	{"src/a.php", `'password' => 'required|min:8',`},
	{"src/A.kt", `val password = findViewById<EditText>(R.id.password)`},
	{"app/a.rb", `validates :password, presence: true`},
	{"app/a.rb", `params.require(:user).permit(:name, :password)`},
	{"README.md", `Set the password in the settings page.`},
	{"app/a.rb", `token = JWT.encode payload, hmac_secret, 'HS256'`},
	{"src/a.js", `<div class="sk-loading-container-wide-2">`},
	{"app/a.rb", `{ token: 1024, key: 5432 }`},
	{"src/a.js", `const password = t("form.label", "Mật khẩu của bạn");`},
}

// What is shown differs from the line only where the rules for code on receipt
// change it already.
func TestMask_HarmlessLines(t *testing.T) {
	changed := 0
	for _, c := range harmlessLines {
		want := strings.ReplaceAll(Received(c.line, c.file), shortMask, Hidden)
		if got := Mask(c.line, c.file); got != want {
			changed++
			t.Errorf("%s\n got %q\nwant %q", c.file, got, want)
		}
	}
	t.Logf("%d of %d harmless lines changed", changed, len(harmlessLines))
}

// More lines of everyday code, which Mask leaves alone.
var harmlessCode = []struct{ file, line string }{
	{"src/a.js", `if (role == "admin") {`},
	{"src/a.js", `setName("sunflower");`},
	{"src/A.java", `if (method.equals("GET")) {`},
	{"src/A.java", `user.setRole("admin");`},
	{"src/A.java", `String password = "";`},
	{"src/A.java", `password.equals("")`},
	{"src/a.js", `const token = isOk ? a : b;`},
	{"src/a.js", `const label = password ? "Change" : "Create";`},
	{"src/a.js", `const mode = hasToken ? 'dark' : 'light';`},
	{"src/a.js", `const passwords = [];`},
	{"src/a.js", `element.addEventListener("keydown", onKey, "once");`},
	{"src/a.js", `i18n.t("auth.password", "Password")`},
	{"src/a.js", `assert(password, "password is required");`},
	{"src/a.js", `console.log("password", "changed");`},
	{"src/a.js", `z.object({ password: z.string().min(8, "Too short") })`},
	{"src/a.js", `router.get("/token", "json");`},
	{"src/a.js", `const { password = "" } = props;`},
	{"src/a.js", `fetch("/api/login", { method: "POST" })`},
	{"src/a.js", `store.connect("state", "props");`},
	{"src/a.js", `const secret = process.env.APP_SECRET || "";`},
	{"src/a.js", "const q = `token=${token}&next=home`;"},
	{"src/a.js", "headers: { Authorization: `Bearer ${token}` }"},
	{"src/a.js", `headers: { "Content-Type": "application/json" }`},
	{"src/a.tsx", `<Input id="password" type="password" autoComplete="new-password" label="Password" />`},
	{"src/a.tsx", `<Label htmlFor="password">Password</Label>`},
	{"app/a.py", `if token.kind == "name" and value == "def":`},
	{"app/a.py", `password = input("Password: ")`},
	{"app/a.py", `subprocess.run(["psql", "-c", "select 1"])`},
	{"app/a.py", `aes = algorithms.AES(key); mode = "CBC"`},
	{"app/a.py", `cipher = AES.new(key, AES.MODE_CBC, iv)`},
	{"app/a.py", `logger.info("login ok", "user", "app")`},
	{"app/a.py", `tokens = ["if", "else", "while"]`},
	{"app/a.py", `salt = os.urandom(16)`},
	{"app/a.py", `user = User(name="app", email="app@example.com", password=password)`},
	{"app/a.py", `raise AuthError("login failed", "E401")`},
	{"app/a.py", `@patch("app.auth.login", "return_value")`},
	{"a.go", `rows, err := db.Query("SELECT token FROM t WHERE id = $1", id)`},
	{"a.go", `hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)`},
	{"a.go", `if err := auth.Login(ctx, user, password); err != nil {`},
	{"a.go", `t.Setenv("DB_PASSWORD", "")`},
	{"a.go", `block, err := aes.NewCipher(key)`},
	{"a.go", `r.Header.Get("Authorization") == ""`},
	{"a.go", `strings.TrimPrefix(h, "Bearer ")`},
	{"a.go", `image := "registry.example.com/app:1.2.3@sha256:abc"`},
	{"Db.cs", `var s = "Server=db;Integrated Security=true;";`},
	{"Db.cs", `cmd.Parameters.AddWithValue("@password", password);`},
	{"src/a.php", `$stmt = $db->prepare("SELECT * FROM users WHERE password = ?");`},
	{"src/a.php", `$sql = "UPDATE users SET password = '$password' WHERE id = $id";`},
	{"run.sh", `curl -u "$USER" https://example.com`},
	{"run.sh", `docker run -p 8080:80 app`},
	{"app/parse.py", `if self._current_token() == 'comma':`},
	{"app/parse.py", `if token.value == "trimmed":`},
	{"app/parse.py", `assert eol_token.text == '\n'`},
	{"app/a.py", "    :param password: The password to use\n    \"\"\"\n    self.password = password\n    run(1)\n\n  def b(self):\n    \"\"\"Text.\"\"\""},
	{"src/a.ts", "document.cookie = `tenant=; path=/; max-age=0`;"},
	{"src/a.ts", `{ value: 'pass', label: 'Pass' },`},
	{"a.go", "err(`no id_token: the provider must grant the \"openid\" scope`)"},
	{"a.go", `contact := "sip:app@example.com:5060"`},
	{"compose.yaml", `image: app:1.2.3`},
	{"README.md", `Use basic authentication or a bearer token.`},
	{"README.md", `The user's password isn't shown, and "token" is a word.`},
}

func TestMask_HarmlessCode(t *testing.T) {
	for _, c := range harmlessCode {
		if got, want := Mask(c.line, c.file), strings.ReplaceAll(Received(c.line, c.file), shortMask, Hidden); got != want {
			t.Errorf("%s\n got %q\nwant %q", c.file, got, want)
		}
		if got := Received(c.line, c.file); got != c.line {
			t.Logf("changed on receipt: %q to %q", c.line, got)
		}
	}
}

// What is hidden for good on receipt is hidden when shown, and nothing more is
// lost on receipt than before the forms for display came.
func TestMask_CoversReceived(t *testing.T) {
	for _, c := range codeForms {
		line, _, values := splitForm(c.line)
		received := Received(line, c.file)
		if got, want := Mask(received, c.file), Mask(line, c.file); got != want {
			t.Errorf("%s: shown from the store %q, shown at once %q", c.name, got, want)
		}
		for _, v := range values {
			if len(v) > 5 && !strings.Contains(received, v) && strings.Contains(Mask(line, c.file), v) {
				t.Errorf("%s: hidden on receipt and shown: %q", c.name, v)
			}
		}
	}
}

// A mask does not tell how long the value is.
func TestMask_TellsNoLength(t *testing.T) {
	for _, line := range []string{`ds.setPassword("%");`, `login("app", "%")`, `var s = "Server=db;Password=%;";`, `password = "%"`} {
		long := Mask(strings.Replace(line, "%", strings.Repeat("sunflower-9", 6), 1), "a.py")
		mid := Mask(strings.Replace(line, "%", "sunflower-9-sunflower", 1), "a.py")
		if long != mid || strings.Contains(long, "sunf") {
			t.Errorf("%q and %q", mid, long)
		}
	}
}
