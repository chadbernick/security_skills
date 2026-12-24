# deserialization (A08 Software and Data Integrity): insecure-deserialization

As of: 2026-12-24. Maps to CWE-502.

## What it is
Untrusted bytes are turned back into objects with a format that can run code while loading (PHP `unserialize`, Python `pickle`/`yaml.load`, Java `ObjectInputStream`, Node `node-serialize`). A crafted payload gives remote code execution.

## Fix (change class: local)
Use a data-only format and validate the shape.

```php
$data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);        // not unserialize($_COOKIE[...])
// if unserialize is unavoidable: unserialize($raw, ['allowed_classes' => false]);
```
```python
data = json.loads(raw)            # or yaml.safe_load(raw)
# pickle is never for untrusted input; sign with hmac if you must round-trip trusted state
```
```java
// Prefer JSON (Jackson with default typing OFF). If ObjectInputStream is required:
ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.dto.*;!*"));
```
- Do not put serialized objects in cookies or hidden fields. Keep state server-side or in a signed, data-only token.
- Keep libraries current: most Java and PHP gadget chains are closed by upgrades (cve-triage covers this).

## Verify
Rerun the scanner. The format in use is JSON or an allowlisted type set.
