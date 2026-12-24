# path-traversal (A01 Broken Access Control): path-traversal, lfi-include

As of: 2026-12-24. Maps to CWE-22 (path traversal), CWE-98 (PHP file inclusion).

## What it is
A file path or include target comes from the request, so `../../etc/passwd` or `php://filter/...` reads files, or `include` runs attacker-chosen code.

## Fix (change class: local)
Map input to an allowlist; if a path is unavoidable, resolve and verify containment.

```php
$pages = ['home' => 'home.php', 'help' => 'help.php'];
include __DIR__ . '/pages/' . ($pages[$_GET['page']] ?? 'home.php');
```
```python
base = os.path.realpath(BASE); p = os.path.realpath(os.path.join(base, name))
if os.path.commonpath([base, p]) != base: abort(400)
# Flask: send_from_directory(BASE, name) does this check for you
```
```js
const p = path.resolve(base, name);
if (!p.startsWith(base + path.sep)) return res.sendStatus(400);
```
- PHP: set `allow_url_include=0`, `allow_url_fopen=0`; run with `open_basedir`.
- Serve user uploads from a separate, non-executable location.
- `path.resolve`, `path.normalize` or `os.path.join` alone are not a fix. `path.resolve('/uploads', '/etc/passwd')` returns `/etc/passwd`, and `normalize` keeps leading `../`. Resolve, then check containment.
- Compare against the base **plus a separator**. `p.startsWith('/srv/uploads')` also accepts `/srv/uploads_private/...`. Use `base + path.sep` (Node), `os.path.commonpath` (Python), `Path.normalize().startsWith(base)` on `java.nio.file.Path` objects (Java compares path components, not strings).
- Express: `res.sendFile(name, { root: BASE })` rejects traversal outside `root`; `res.sendFile(path.join(BASE, name))` does not.
- If the llm-app-hardening skill is installed, its path-traversal cookbook covers the same fix for AI-agent file tools.

## Verify
Rerun the scanner. Live: request `?page=../../../../etc/passwd`; it must not return file contents.

## Lab
DVWA `fi/` (file inclusion) takes `page` straight from the request. The scanner misses it because the value is assigned on one line and included on another; this is the multi-line case to check by hand.

## File writes and archives (path-traversal-write, zip-slip)
A traversal in a write is worse than in a read: `../` in a written path overwrites application code, templates, `.ssh/authorized_keys` or cron files, which turns it into code execution. Archives carry their own paths: extracting a zip or tar uses names chosen by whoever built it (Zip Slip).

- Build written paths from a generated name (`uuid4().hex + ext`), never from request input; if a user-chosen name is required, resolve it and check containment exactly as for reads, before opening the file.
- Python `tarfile`: `tar.extractall(dest, filter="data")` (3.12+; backported to 3.8.17+). `zipfile` already strips `..` and absolute paths.
- Java: for each entry, `Path out = dest.resolve(entry.getName()).normalize(); if (!out.startsWith(dest)) throw ...`.
- Go: `if !filepath.IsLocal(f.Name) { return err }` (Go 1.20+), then `filepath.Join(dst, f.Name)`; or `os.Root` (Go 1.24+).
- Node: for each entry, `const out = path.resolve(dest, entry.path); if (!out.startsWith(path.resolve(dest) + path.sep)) throw ...`. Reject symlink entries.
