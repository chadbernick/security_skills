# command-injection (A03 Injection): command-injection, code-eval

As of: 2026-12-24. Maps to CWE-78 (OS command injection), CWE-95 (eval injection).

## What it is
Input reaches a shell or an evaluator, so an attacker appends commands (`127.0.0.1; id`) or runs code. Impact is code execution as the web user.

## Fix (change class: local)
Do not use a shell. Pass an argument list, validate input against a strict format, and never `eval` data.

```php
// validate then escape; better, avoid the shell (use a library)
if (!filter_var($ip, FILTER_VALIDATE_IP)) { http_response_code(400); exit; }
$out = shell_exec('ping -c 1 ' . escapeshellarg($ip));
```
```python
subprocess.run(["ping", "-c", "1", ip], check=False, timeout=5)   # list form, shell=False
# never: os.system(...), subprocess.run(cmd, shell=True), eval(), exec()
```
```js
const { execFile } = require('child_process');
execFile('ping', ['-c', '1', ip], { timeout: 5000 }, cb);          // not exec(`ping ${ip}`)
// replace eval(expr) with a real parser, e.g. a math-expression library or JSON.parse for data
```
```java
new ProcessBuilder("ping", "-c", "1", ip).start();                  // not Runtime.exec("ping " + ip)
```
- Allowlist by format first (`ip` must parse as an IP). Escaping is a second layer, not the first.
- PHP: `escapeshellcmd()` is not a fix. It escapes shell metacharacters but still lets the attacker add arguments (`-o /var/www/x.php`, `--checkpoint-action=exec=...`). Use `escapeshellarg()` on each argument, or better, `proc_open()` with an argument array (PHP 7.4+).
- Python and Node: `assert` is a plain check there, not an evaluator; in PHP before 8.0, `assert($string)` evaluates the string as code.
- Prefer a language library over shelling out (DNS, ping, image, archive libraries).
- Run the service as a non-root user in a container with no extra capabilities (see container-hardening).

## Verify
Rerun the scanner. Live: submit `127.0.0.1; id`; a fixed app rejects it or prints no `uid=`.

## Lab
DVWA `exec/source/low.php` runs `shell_exec('ping ' . $target)` and gave the red-team agent RCE as `www-data`. Juice Shop `routes/captcha.ts` and `userProfile.ts` call `eval()` on input-derived strings.
