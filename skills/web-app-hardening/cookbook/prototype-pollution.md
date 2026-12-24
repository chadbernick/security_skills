# prototype-pollution (A08 Software and Data Integrity): prototype-pollution

As of: 2026-12-24. Maps to CWE-1321.

## What it is
JavaScript code merges request JSON into an object recursively (`_.merge(config, req.body)`, a hand-written deep merge), or assigns by attacker-chosen keys (`obj[req.body.key][req.body.sub] = value`, `_.set(obj, req.query.path, v)`). A key of `__proto__` or `constructor.prototype` then adds properties to every object in the process: `isAdmin` becomes true on every user, an options object gains `shell: true`, or a template engine picks up an injected option and runs code.

## Fix (change class: local)
- Don't deep-merge request data. Validate it against a schema (zod, ajv with `removeAdditional`), then copy known fields.
- If you must merge, block the keys and use objects without a prototype:
```js
const BAD = new Set(['__proto__', 'constructor', 'prototype']);
function safeMerge(dst, src) {
  for (const k of Object.keys(src)) {
    if (BAD.has(k)) continue;
    const v = src[k];
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      dst[k] = safeMerge(Object.hasOwn(dst, k) ? dst[k] : Object.create(null), v);
    } else dst[k] = v;
  }
  return dst;
}
```
- Use `Map` for attacker-keyed data, and `Object.hasOwn(obj, k)` instead of `obj[k]` for lookups.
- Keep lodash current (merge, set, zipObjectDeep and defaultsDeep have had pollution CVEs; cve-triage covers upgrades).
- Node 22+: `--disable-proto=delete` removes `__proto__` as an accessor, as defense in depth.

## Verify
Rerun the scanner. Live: send `{"__proto__":{"polluted":"yes"}}` (and `{"constructor":{"prototype":{"polluted":"yes"}}}`) to the endpoint, then check that `({}).polluted` is undefined in the process (a debug endpoint in a test build, or a unit test).
