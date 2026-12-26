# path-traversal (path-join-unsafe, tool-file-write)

As of: 2026-12-24. OWASP LLM05:2025; Agentic ASI02:2026 Tool Misuse, ASI05:2026 Unexpected Code Execution.

## What it is
- **path-join-unsafe (high):** a document or file tool reads a path built from its argument (`os.path.join`, `Path(base) / name`, `joinpath`, `open(f"{BASE}/{name}")`, `fs.readFile`) with no real containment check. `../../.env` or an absolute path reads anything the process can.
- **tool-file-write (critical):** the same for writes and deletes (`open(p, "w")`, `write_text`, `unlink`, `shutil.move`, `fs.writeFile`). Writing outside the sandbox overwrites code, config, `~/.ssh/authorized_keys` or a cron file: path traversal becomes code execution.

What counts as containment: the path is **resolved** (`os.path.realpath`, `Path.resolve()`) and **compared** with `os.path.commonpath` or `Path.is_relative_to`, or `startswith(base + os.sep)`; or a validator the tool calls on the way does it (`validate_path`, `safe_join`...). These don't count: `os.path.commonprefix` (a string prefix: `/srv/docs-evil` passes), `normpath`/`abspath` (don't resolve symlinks), `relpath`, and a bare `startswith(base)`.

## Fix (change class: local)
```python
def read_doc(name):
    base = Path(DOCS).resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base):
        raise ValueError("path outside the document root")
    return target.read_text()
```
- Better: don't take a path. Map an allowlisted document key to a fixed file.
- For write tools: a dedicated workspace directory per conversation, `O_NOFOLLOW` or a check after open, no executable bit, and a human approval step for writes outside scratch space (cookbook/human-approval.md).
- Node: `const t = path.resolve(base, name); if (path.relative(base, t).startsWith("..") || path.isAbsolute(path.relative(base, t))) throw ...`.

## Verify
Rerun SCAN. Regression test: `../secrets/flag.txt`, `/etc/passwd`, and a symlink inside the base that points out; each must be refused.
