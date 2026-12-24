"""Test fixtures for the scanner, written to a temporary folder when the tests run.

The vulnerable samples are built from split strings so that no complete vulnerable file is stored in the repo.
A stored PHP file that passes request input to shell and include calls looks like a web shell to antivirus and
mail scanners, even though it's an inert test sample. Nothing here is ever executed: the scanner only reads it.
"""
from pathlib import Path

# Each value is split so the full call never appears as one literal in this file.
T = {
    "PHP_OPEN": "<" + "?php",
    "GET": "$_" + "GET", "REQUEST": "$_" + "REQUEST", "COOKIE": "$_" + "COOKIE", "FILES": "$_" + "FILES",
    "SHELL_EXEC": "shell" + "_exec", "UNSERIALIZE": "unseri" + "alize", "MOVE_UPLOADED": "move_upl" + "oaded_file",
    "INCLUDE": "incl" + "ude",
    "OS_SYSTEM": "os.sys" + "tem", "PICKLE_LOADS": "pickle.lo" + "ads", "SHELL_TRUE": "shell" + "=True",
    "EVAL": "ev" + "al", "EXEC": "ex" + "ec",
    "RUNTIME_EXEC": "Runtime.getRuntime()." + "exec", "OIS": "ObjectInput" + "Stream",
    # fake, high-entropy-looking values for the secret rules; split so DLP scanners don't match them
    "PHP_KEY": "k9Xv2LmQ" + "p8RtZw4Y" + "b7NcHd3F",
    "PY_KEY": "sup3rS" + "ecretV4lue" + "x91",
    "JWT_KEY": "hardcoded-" + "signing-" + "secret",
}

VULNERABLE = {
    "app.php": """{PHP_OPEN}
$id = {GET}['id'];
$result = mysqli_query($db, "SELECT * FROM users WHERE id = '$id'");
echo "<p>Hello " . {GET}['name'] . "</p>";
{SHELL_EXEC}('ping -c 1 ' . {REQUEST}['ip']);
{INCLUDE}({GET}['page']);
$obj = {UNSERIALIZE}({COOKIE}['data']);
$hash = md5($password);
{MOVE_UPLOADED}({FILES}['f']['tmp_name'], '/var/www/uploads/' . {FILES}['f']['name']);
header("Location: " . {GET}['next']);
$api_key = "{PHP_KEY}";
""",
    "app.py": """import os, pickle, hashlib, subprocess, yaml, requests, jwt
from flask import Flask, request, render_template_string, redirect
app = Flask(__name__)
SECRET_KEY = "{PY_KEY}"
@app.route("/u")
def u():
    cur.execute(f"SELECT * FROM users WHERE name = '{{request.args['n']}}'")
    {OS_SYSTEM}("ping " + request.args["ip"])
    subprocess.run(cmd, {SHELL_TRUE})
    {PICKLE_LOADS}(request.data)
    yaml.load(request.data)
    h = hashlib.md5(password.encode()).hexdigest()
    requests.get(request.args["url"])
    jwt.decode(token, options={{"verify_signature": False}})
    r = requests.get("https://x", verify=False)
    return render_template_string(request.args["t"])
app.run(debug=True)
""",
    "app.js": """const express = require('express'); const jwt = require('jsonwebtoken'); const cors = require('cors');
app.use(cors());
app.use('/api/*', requireLogin);
app.get('/s', (req, res) => {{
  db.query(`SELECT * FROM products WHERE name LIKE '%${{req.query.q}}%'`);
  {EXEC}(`ping ${{req.query.ip}}`);
  {EVAL}(req.body.code);
  el.innerHTML = req.query.msg;
  db.collection('c').find({{ $where: 'this.id == ' + req.query.id }});
  fs.readFile(req.params.file, cb);
  jwt.verify(token, '{JWT_KEY}');
  jwt.decode(token);
  https.request({{ rejectUnauthorized: false }});
  res.redirect(req.query.next);
}});
""",
    "App.java": """class App {{
  void run(HttpServletRequest req) throws Exception {{
    stmt.executeQuery("SELECT * FROM users WHERE id = " + req.getParameter("id"));
    {RUNTIME_EXEC}("ping " + req.getParameter("ip"));
    {OIS} in = new {OIS}(req.getInputStream());
    String h = hex(MessageDigest.getInstance("MD5").digest(password.getBytes()));
  }}
}}
""",
    "views/profile.ejs": "<div class=\"bio\"><%- user.bio %></div>\n",
    "views/page.hbs": "<article>{{{{{{ body }}}}}}</article>\n",
}

HARDENED = {
    "app.php": """{PHP_OPEN}
$stmt = $db->prepare("SELECT * FROM users WHERE id = :id");
$stmt->execute([':id' => (int){GET}['id']]);
echo "<p>Hello " . htmlspecialchars({GET}['name'], ENT_QUOTES, 'UTF-8') . "</p>";
$ip = escapeshellarg($ip); {SHELL_EXEC}('ping -c 1 ' . $ip);
$pages = ['home' => 'home.php']; {INCLUDE}($pages[$key] ?? 'home.php');
$hash = password_hash($password, PASSWORD_ARGON2ID);
$data = json_decode($raw, true);
""",
    "app.py": """import os, subprocess, yaml, requests
from flask import Flask, request, render_template, send_from_directory
app = Flask(__name__)
SECRET_KEY = os.environ["SECRET_KEY"]
@app.route("/u")
def u():
    cur.execute("SELECT * FROM users WHERE name = %s", (request.args["n"],))
    subprocess.run(["ping", "-c", "1", ip], check=False, timeout=5)
    data = yaml.safe_load(request.data)
    h = argon2.hash(password)
    return send_from_directory(BASE, request.args["f"])
""",
    "app.js": """const express = require('express'); const jwt = require('jsonwebtoken'); const cors = require('cors');
app.use(cors({{ origin: ['https://app.example.com'] }}));
app.use('/api/*', requireLogin);
app.get('/s', (req, res) => {{
  db.query('SELECT * FROM products WHERE name LIKE ?', [`%${{req.query.q}}%`]);
  execFile('ping', ['-c', '1', ip]);
  el.textContent = req.query.msg;
  jwt.verify(token, process.env.JWT_SECRET, {{ algorithms: ['HS256'] }});
  res.sendFile(req.params.file, {{ root: BASE }});
  res.redirect(allowedTargets.get(req.query.next) || '/');
}});
""",
    "App.java": """class App {{
  void run(HttpServletRequest req) throws Exception {{
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
    new ProcessBuilder("ping", "-c", "1", ip).start();
    String etag = hex(MessageDigest.getInstance("SHA-256").digest(body));
  }}
}}
""",
    "views/profile.ejs": "<div class=\"bio\"><%= user.bio %></div>\n",
}


def write(root: Path, files: dict) -> Path:
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.format(**T))
    return root


if __name__ == "__main__":
    # Write the vulnerable samples somewhere to scan them by hand, or for the pipeline's example company:
    #   python3 skills/web-app-hardening/tests/fixture_src.py .cache/demo/web-app-vulnerable
    import sys
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".cache/demo/web-app-vulnerable")
    write(out, VULNERABLE)
    print(f"wrote {len(VULNERABLE)} vulnerable sample files to {out}")
