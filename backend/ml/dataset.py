"""Curated training corpus for the SecAI code classifier.

Templates are hand-written vulnerable/safe snippets for Python, Java and PHP.
Each template is expanded into variants (identifier renaming, neutral comments,
string-table changes, whitespace) and all variants of a template share a group
id so cross-validation never leaks a template between train and test.

The corpus is intentionally a security-focused benchmark, not a scrape of
real-world repositories. Metrics in artifacts/metrics.json describe
performance on this benchmark.
"""

import random
import re
import zlib
from dataclasses import dataclass
from typing import Dict, List

PYTHON_TEMPLATES = {
    "CWE-89": [
        """def fetch_user(user_id):
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return cursor.fetchone()""",
        """def search_products(term):
    query = f"SELECT * FROM products WHERE title LIKE '%{term}%'"
    cursor.execute(query)
    return cursor.fetchall()""",
        """def load_account(account):
    sql = "SELECT * FROM accounts WHERE email = '{}'".format(account)
    cursor.execute(sql)
    return cursor.fetchall()""",
        """def find_order(order_id):
    cursor.execute("SELECT * FROM orders WHERE id = %s" % order_id)
    return cursor.fetchone()""",
        """def profile(request):
    user = request.args.get("user")
    return db.raw("SELECT * FROM users WHERE name = '" + user + "'")""",
        """def lookup(conn, value):
    conn.execute("SELECT * FROM records WHERE code = %s" % value)
    return conn.fetchall()""",
    ],
    "CWE-79": [
        """def welcome(request):
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")""",
        """def greet(request):
    return "<h1>" + request.args.get("name") + "</h1>\"""",
        """def render_comment(request):
    comment = request.form.get("comment")
    return f"<div class='comment'>{comment}</div>\"""",
        """from markupsafe import Markup

def bio(user_input):
    return Markup("<p>" + user_input + "</p>")""",
        """def echo_title(request):
    title = request.args.get("title")
    return "<div>%s</div>" % title""",
        """def page(request):
    q = request.args.get("q")
    return render_template_string("<span>%s</span>" % q)""",
    ],
    "CWE-798": [
        """password = "P@ssw0rd2024!"

def connect():
    return login("admin", password)""",
        """API_KEY = "sk_live_9f18c2a7b4e6d03f"

def client():
    return ServiceClient(api_key=API_KEY)""",
        """secret = "jwt-signing-secret-2024"

def sign(payload):
    return encode(payload, secret)""",
        """token = "ghp_8f3k29dk39fk20dk39fk20dk39fk20dk"

def push():
    return remote.push(token=token)""",
        """DB_PASSWORD = "db_prod_pass_7781"

def engine():
    return create_engine("postgresql://app:" + DB_PASSWORD + "@db/app")""",
        """SMTP_PASSWORD = "mail-pass-4412"

def sender():
    return SmtpClient("mail.corp.local", password=SMTP_PASSWORD)""",
    ],
    "CWE-78": [
        """import os

def ping(host):
    return os.system("ping -c 1 " + host)""",
        """import os

def list_dir(path):
    return os.popen("ls -la " + path).read()""",
        """import subprocess

def run(cmd):
    return subprocess.run(cmd, shell=True)""",
        """import subprocess

def backup(folder):
    return subprocess.Popen(f"tar -czf backup.tar {folder}", shell=True)""",
        """def calculate(expr):
    return eval(expr)""",
        """def execute(request):
    code = request.args.get("code")
    return exec(code)""",
    ],
    "CWE-22": [
        """def read_file(request):
    return open(request.args.get("file")).read()""",
        """import os

def download(name):
    return open(os.path.join("/var/www/files", name)).read()""",
        """from pathlib import Path

def load(name):
    return Path(name).read_text()""",
        """import shutil

def copy(request):
    shutil.copy(request.form["src"], "/tmp/output.bin")""",
        """def view(user_input):
    with open(user_input, "r") as handle:
        return handle.read()""",
        """from flask import send_file

def asset(request):
    return send_file(request.args.get("path"))""",
    ],
    "CWE-327": [
        """import hashlib

def digest(data):
    return hashlib.md5(data).hexdigest()""",
        """import hashlib

def checksum(payload):
    return hashlib.sha1(payload).hexdigest()""",
        """import hmac
import hashlib

def sign(key, msg):
    return hmac.new(key, msg, hashlib.md5).hexdigest()""",
        """import hashlib

def fingerprint(value):
    return hashlib.new("md5", value).hexdigest()""",
        """from hashlib import md5

def store(password):
    return md5(password.encode()).hexdigest()""",
        """from Crypto.Hash import MD5

def short_hash(secret):
    return MD5.new(secret).hexdigest()""",
    ],
    "safe": [
        """def build_query(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return cursor.fetchone()""",
        """from sqlalchemy import text

def find(conn, account):
    return conn.execute(text("SELECT * FROM users WHERE email = :email"), {"email": account})""",
        """def list_orders(request):
    return Order.objects.filter(customer_id=request.user.id)""",
        """import psycopg2

def get_user(conn, user_id):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return cur.fetchone()""",
        """from flask import render_template

def welcome(name):
    return render_template("welcome.html", name=name)""",
        """from markupsafe import escape

def bio(user_input):
    return "<p>" + escape(user_input) + "</p>\"""",
        """import html

def comment(text):
    return "<div>" + html.escape(text) + "</div>\"""",
        """from django.template.loader import render_to_string

def page(request):
    return render_to_string("page.html", {"q": request.GET.get("q", "")})""",
        """import os

def connect():
    password = os.environ.get("DB_PASSWORD")
    return login("admin", password)""",
        """import os

def client():
    return ServiceClient(api_key=os.getenv("API_KEY"))""",
        """from config import settings

def sign(payload):
    return encode(payload, settings.SECRET_KEY)""",
        """import subprocess

def ping(host):
    return subprocess.run(["ping", "-c", "1", host], check=False)""",
        """import shlex
import subprocess

def search(path):
    return subprocess.run("ls -la " + shlex.quote(path), shell=True)""",
        """import subprocess

def extract(archive, destination):
    return subprocess.run(["tar", "-xzf", archive, "-C", destination])""",
        """import os

def read_file(filename):
    base = "/var/www/files"
    target = os.path.join(base, os.path.basename(filename))
    return open(target).read()""",
        """from pathlib import Path

def load(name):
    base = Path("/var/www/files").resolve()
    target = (base / name).resolve()
    if not str(target).startswith(str(base)):
        raise ValueError("invalid path")
    return target.read_text()""",
        """import hashlib

def digest(data):
    return hashlib.sha256(data).hexdigest()""",
        """import bcrypt

def store(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())""",
    ],
}

JAVA_TEMPLATES = {
    "CWE-89": [
        """public void findUser(String userId, Statement stmt) throws Exception {
    ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
}""",
        """public ResultSet search(String name, Statement stmt) throws Exception {
    String query = "SELECT * FROM accounts WHERE name = '" + name + "'";
    return stmt.executeQuery(query);
}""",
        """public void load(String email, Statement stmt) throws Exception {
    String sql = String.format("SELECT * FROM users WHERE email = '%s'", email);
    stmt.executeQuery(sql);
}""",
        """public PreparedStatement build(Connection conn, String name) throws Exception {
    return conn.prepareStatement("SELECT * FROM users WHERE name = '" + name + "'");
}""",
        """public List<Map<String, Object>> list(String name, JdbcTemplate jdbc) {
    return jdbc.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
}""",
        """public Object find(String id, EntityManager em) {
    return em.createNativeQuery("SELECT * FROM orders WHERE id = " + id).getSingleResult();
}""",
    ],
    "CWE-79": [
        """protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
    response.getWriter().println(request.getParameter("name"));
}""",
        """protected void render(HttpServletRequest request, PrintWriter out) {
    out.write("<h1>" + request.getParameter("title") + "</h1>");
}""",
        """public void comment(HttpServletRequest request, PrintWriter writer) {
    writer.write(String.format("<div>%s</div>", request.getParameter("comment")));
}""",
        """public void profile(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String html = "<p>" + request.getParameter("bio") + "</p>";
    response.getWriter().write(html);
}""",
        """public void echo(HttpServletRequest request, JspWriter out) throws IOException {
    out.print(request.getParameter("q"));
}""",
        """public void show(String userInput, PrintWriter out) {
    out.println("<span>" + userInput + "</span>");
}""",
    ],
    "CWE-798": [
        """public class DbConfig {
    private static final String PASSWORD = "Pr0dPass!2024";
}""",
        """public class ApiConfig {
    public static final String API_KEY = "sk_live_7d12a9f3c8b5";
}""",
        """public class TokenConfig {
    private String secret = "jwt-secret-998812";
}""",
        """public class PushConfig {
    static final String TOKEN = "ghp_2f8k39dk20dk39fk20dk39fk20dk";
}""",
        """public class MailConfig {
    private static final String SMTP_PASSWORD = "mailpass4412";
}""",
        """public class AwsConfig {
    private final String secretKey = "aws_secret_91kf02kf93";
}""",
    ],
    "CWE-78": [
        """public void ping(String host) throws IOException {
    Runtime.getRuntime().exec("ping -c 1 " + host);
}""",
        """public void run(String command) throws IOException {
    Runtime.getRuntime().exec("sh -c " + command);
}""",
        """public Process list(String dir) throws IOException {
    return new ProcessBuilder("bash", "-c", "ls -la " + dir).start();
}""",
        """public Process execute(HttpServletRequest request) throws IOException {
    return Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", request.getParameter("cmd")});
}""",
        """public Object eval(String expression) throws Exception {
    return new ScriptEngineManager().getEngineByName("js").eval(expression);
}""",
        """public void shell(String arg) throws IOException {
    Runtime.getRuntime().exec("cmd /c " + arg);
}""",
    ],
    "CWE-22": [
        """public byte[] read(HttpServletRequest request) throws IOException {
    return new FileInputStream(request.getParameter("file")).readAllBytes();
}""",
        """public File open(String fileName) {
    return new File("/var/data", fileName);
}""",
        """public byte[] load(HttpServletRequest request) throws IOException {
    return Files.readAllBytes(Paths.get(request.getParameter("path")));
}""",
        """public String view(String userPath) throws IOException {
    return new String(Files.readAllBytes(new File(userPath).toPath()));
}""",
        """public InputStream stream(String name) throws IOException {
    return Files.newInputStream(Paths.get("/srv/files", name));
}""",
        """public File resolve(String name) {
    return new File("/srv/files/" + name);
}""",
    ],
    "CWE-327": [
        """public String hash(String password) throws Exception {
    MessageDigest md = MessageDigest.getInstance("MD5");
    return new BigInteger(1, md.digest(password.getBytes())).toString(16);
}""",
        """public String sign(String data) throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-1");
    return Base64.getEncoder().encodeToString(md.digest(data.getBytes()));
}""",
        """public String digest(String value) {
    return DigestUtils.md5Hex(value);
}""",
        """public byte[] checksum(byte[] payload) throws Exception {
    return MessageDigest.getInstance("MD5").digest(payload);
}""",
        """public String mac(String key, String message) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA1");
    mac.init(new SecretKeySpec(key.getBytes(), "HmacSHA1"));
    return Base64.getEncoder().encodeToString(mac.doFinal(message.getBytes()));
}""",
        """public String legacy(String password) throws Exception {
    return new String(MessageDigest.getInstance("SHA1").digest(password.getBytes()));
}""",
    ],
    "safe": [
        """public User find(String userId, Connection conn) throws SQLException {
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
    ps.setString(1, userId);
    return map(ps.executeQuery());
}""",
        """public List<Map<String, Object>> list(String name, JdbcTemplate jdbc) {
    return jdbc.queryForList("SELECT * FROM users WHERE name = ?", name);
}""",
        """public Object find(String id, EntityManager em) {
    return em.createQuery("SELECT o FROM Order o WHERE o.id = :id")
             .setParameter("id", id)
             .getSingleResult();
}""",
        """public void render(HttpServletRequest request, PrintWriter out) {
    String safe = Encode.forHtml(request.getParameter("name"));
    out.write("<h1>" + safe + "</h1>");
}""",
        """public void comment(String text, PrintWriter writer) {
    writer.write("<div>" + StringEscapeUtils.escapeHtml4(text) + "</div>");
}""",
        """public void profile(String bio, Model model) {
    model.addAttribute("bio", bio);
}""",
        """public class DbConfig {
    private static final String PASSWORD = System.getenv("DB_PASSWORD");
}""",
        """public class ApiConfig {
    public static final String API_KEY = System.getenv("API_KEY");
}""",
        """public class JwtConfig {
    private final String secret = System.getenv("JWT_SECRET");
}""",
        """public Process ping(String host) throws IOException {
    return new ProcessBuilder("ping", "-c", "1", host).start();
}""",
        """public Process list(String dir) throws IOException {
    return new ProcessBuilder("ls", "-la", dir).start();
}""",
        """public Process run(String action) throws IOException {
    Map<String, List<String>> commands = Map.of("disk", List.of("df", "-h"));
    return new ProcessBuilder(commands.get(action)).start();
}""",
        """public Path resolve(String name) throws IOException {
    Path base = Paths.get("/srv/files").toRealPath();
    Path target = base.resolve(name).normalize();
    if (!target.startsWith(base)) {
        throw new IOException("invalid path");
    }
    return target;
}""",
        """public File open(String name) {
    String safeName = FilenameUtils.getName(name);
    return new File("/var/data", safeName);
}""",
        """public String hash(String password) throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    return Base64.getEncoder().encodeToString(md.digest(password.getBytes()));
}""",
        """public String store(String password) {
    return BCrypt.hashpw(password, BCrypt.gensalt());
}""",
        """public String token() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.getUrlEncoder().encodeToString(bytes);
}""",
        """public String mac(String key, String message) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key.getBytes(), "HmacSHA256"));
    return Base64.getEncoder().encodeToString(mac.doFinal(message.getBytes()));
}""",
    ],
}

PHP_TEMPLATES = {
    "CWE-89": [
        """$id = $_GET['id'];
$conn->query("SELECT * FROM users WHERE id = " . $id);""",
        """$name = $_POST['name'];
mysqli_query($conn, "SELECT * FROM accounts WHERE name = '" . $name . "'");""",
        """$sql = "SELECT * FROM users WHERE id = $_GET[id]";
$result = mysql_query($sql);""",
        """$email = $_REQUEST['email'];
$pdo->query("SELECT * FROM users WHERE email = '" . $email . "'");""",
        """$code = $_GET['code'];
$sql = sprintf("SELECT * FROM records WHERE code = '%s'", $code);
$conn->query($sql);""",
        """$term = $_POST['term'];
$wpdb->query("DELETE FROM logs WHERE message LIKE '%" . $term . "%'");""",
    ],
    "CWE-79": [
        """echo $_GET['name'];""",
        """print $_POST['comment'];""",
        """$msg = $_REQUEST['msg'];
echo "<div>" . $msg . "</div>";""",
        """printf("<h1>%s</h1>", $_GET['title']);""",
        """$user = $_GET['user'];
echo "<span>" . $user . "</span>";""",
        """$q = $_REQUEST['q'];
echo "<input value='" . $q . "'>";""",
    ],
    "CWE-798": [
        """$password = "P@ssw0rd2024!";
$conn = new PDO($dsn, "admin", $password);""",
        """define('API_KEY', 'sk_live_7d12a9f3c8b5');
$client = new ApiClient(API_KEY);""",
        """$db_password = "db_prod_pass_7781";
$pdo = new PDO($dsn, "app", $db_password);""",
        """$secret = "jwt-signing-secret-2024";
$token = jwt_encode($payload, $secret);""",
        """$token = "ghp_2f8k39dk20dk39fk20dk39fk20dk";
push_remote($repo, $token);""",
        """$config = ['smtp_password' => 'mailpass4412'];
send_mail($config);""",
    ],
    "CWE-78": [
        """system($_GET['cmd']);""",
        """$host = $_POST['host'];
exec("ping -c 1 " . $host);""",
        """$dir = $_REQUEST['dir'];
shell_exec("ls -la " . $dir);""",
        """$file = $_GET['file'];
passthru("cat " . $file);""",
        """eval($_POST['code']);""",
        """$dir = $_GET['dir'];
$out = `ls -la $dir`;
echo $out;""",
    ],
    "CWE-22": [
        """include($_GET['page']);""",
        """$file = $_GET['file'];
echo file_get_contents($file);""",
        """$handle = fopen($_REQUEST['path'], 'r');
echo fread($handle, 4096);""",
        """readfile($_GET['download']);""",
        """$base = '/var/www/pages/';
require_once($base . $_GET['page']);""",
        """unlink($_POST['file']);""",
    ],
    "CWE-327": [
        """$hash = md5($password);""",
        """$digest = sha1($data);""",
        """$token = hash('md5', $payload);""",
        """$signature = hash('sha1', $message);""",
        """$hashed = crypt($password, '$1$' . $salt);""",
        """$sig = sha1($secret . $message);""",
    ],
    "safe": [
        """$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);
$user = $stmt->fetch();""",
        """$stmt = mysqli_prepare($conn, "SELECT * FROM accounts WHERE name = ?");
mysqli_stmt_bind_param($stmt, "s", $_POST['name']);
mysqli_stmt_execute($stmt);""",
        """$name = htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo "<h1>" . $name . "</h1>";""",
        """$comment = htmlentities($_POST['comment'], ENT_QUOTES, 'UTF-8');
echo "<div>" . $comment . "</div>";""",
        """$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
echo (int) $id;""",
        """$password = getenv('DB_PASSWORD');
$pdo = new PDO($dsn, 'app', $password);""",
        """$apiKey = getenv('API_KEY');
$client = new ApiClient($apiKey);""",
        """$secret = $_ENV['JWT_SECRET'];
$token = jwt_encode($payload, $secret);""",
        """$host = $_POST['host'];
exec("ping -c 1 " . escapeshellarg($host));""",
        """$command = $_POST['action'];
$allowed = ['disk' => 'df -h', 'memory' => 'free -m'];
exec($allowed[$command] ?? 'true');""",
        """$file = basename($_GET['file']);
echo file_get_contents('/var/www/files/' . $file);""",
        """$base = realpath('/var/www/files');
$target = realpath($base . '/' . $_GET['file']);
if (strpos($target, $base) !== 0) {
    exit('invalid path');
}
readfile($target);""",
        """$hash = password_hash($password, PASSWORD_DEFAULT);""",
        """$digest = hash('sha256', $payload);""",
        """$token = bin2hex(random_bytes(32));""",
        """$signature = hash_hmac('sha256', $message, $secret);""",
        """$stmt = $pdo->prepare("SELECT * FROM records WHERE code = ?");
$stmt->execute([$_GET['code']]);""",
        """$page = in_array($_GET['page'], ['home', 'about'], true) ? $_GET['page'] : 'home';
include __DIR__ . '/pages/' . $page . '.php';""",
    ],
}

RAW_TEMPLATES: Dict[str, Dict[str, List[str]]] = {
    "python": PYTHON_TEMPLATES,
    "java": JAVA_TEMPLATES,
    "php": PHP_TEMPLATES,
}

LANGUAGES = list(RAW_TEMPLATES.keys())
LABELS = ["safe", "CWE-89", "CWE-79", "CWE-798", "CWE-78", "CWE-22", "CWE-327"]
CWE_LABELS = [label for label in LABELS if label != "safe"]

_IDENTIFIERS = {
    "python": [
        ("user_id", "record_id"), ("user_input", "raw_value"), ("username", "login_name"),
        ("query", "sql_text"), ("sql", "statement_text"), ("filename", "target_file"),
        ("filepath", "target_path"), ("cmd", "shell_cmd"), ("command", "shell_cmd"),
        ("password", "passphrase"), ("secret", "private_value"), ("token", "access_token"),
        ("api_key", "service_key"), ("host", "target_host"), ("value", "input_value"),
        ("data", "payload"), ("name", "display_name"), ("account", "customer_email"),
    ],
    "java": [
        ("userId", "recordId"), ("userInput", "rawValue"), ("userName", "loginName"),
        ("query", "sqlText"), ("sql", "statementText"), ("fileName", "targetFile"),
        ("command", "shellCommand"), ("password", "passphrase"), ("secret", "privateValue"),
        ("token", "accessToken"), ("apiKey", "serviceKey"), ("host", "targetHost"),
        ("name", "displayName"), ("email", "contactEmail"), ("payload", "body"),
    ],
    "php": [
        ("$user_id", "$record_id"), ("$user_input", "$raw_value"), ("$username", "$login_name"),
        ("$query", "$sql_text"), ("$sql", "$statement_text"), ("$filename", "$target_file"),
        ("$cmd", "$shell_cmd"), ("$command", "$shell_command"), ("$password", "$passphrase"),
        ("$secret", "$private_value"), ("$token", "$access_token"), ("$api_key", "$service_key"),
        ("$host", "$target_host"), ("$name", "$display_name"), ("$data", "$payload"),
    ],
}

_TABLE_SWAPS = [
    ("users", "members"), ("accounts", "customers"), ("orders", "purchases"),
    ("products", "items"), ("records", "entries"), ("logs", "events"),
]

_COMMENTS = {
    "python": ["# request pipeline", "# service layer", "# data access helper", "# internal utility"],
    "java": ["// request pipeline", "// service layer", "// data access helper", "// controller method"],
    "php": ["// request pipeline", "// service layer", "// data access helper", "// page handler"],
}

_COMMENT_PREFIX = {"python": "#", "java": "//", "php": "//"}


@dataclass(frozen=True)
class Sample:
    code: str
    label: str
    language: str
    group: str


def _make_variants(template: str, language: str, group: str, count: int) -> List[str]:
    rng = random.Random(zlib.crc32(group.encode("utf-8")))
    variants = [template]
    renames = _IDENTIFIERS[language]
    for _ in range(max(0, count - 1)):
        text = template
        for old, new in rng.sample(renames, k=2):
            if language == "php":
                text = re.sub(re.escape(old) + r"\b", new, text)
            else:
                text = re.sub(rf"\b{re.escape(old)}\b", new, text)

        for old, new in rng.sample(_TABLE_SWAPS, k=rng.randint(0, 1)):
            text = text.replace(old, new)

        if rng.random() < 0.6:
            prefix = _COMMENT_PREFIX[language]
            comment = rng.choice(_COMMENTS[language])[len(prefix):].strip()
            text = f"{prefix} {comment}\n" + text
        if rng.random() < 0.3:
            text = text + "\n"
        variants.append(text)
    return variants


def build_samples(variants_per_template: int = 10) -> List[Sample]:
    samples: List[Sample] = []
    for language, by_label in RAW_TEMPLATES.items():
        for label, templates in by_label.items():
            for index, template in enumerate(templates):
                group = f"{language}:{label}:{index}"
                for code in _make_variants(template, language, group, variants_per_template):
                    samples.append(Sample(code=code, label=label, language=language, group=group))
    return samples


def dataset_summary() -> Dict[str, object]:
    samples = build_samples()
    per_language = {language: 0 for language in LANGUAGES}
    per_label = {label: 0 for label in LABELS}
    groups = set()
    templates = 0
    for language, by_label in RAW_TEMPLATES.items():
        for label, items in by_label.items():
            templates += len(items)
    for sample in samples:
        per_language[sample.language] += 1
        per_label[sample.label] += 1
        groups.add(sample.group)
    return {
        "samples": len(samples),
        "groups": len(groups),
        "templates": templates,
        "per_language": per_language,
        "per_label": per_label,
    }
