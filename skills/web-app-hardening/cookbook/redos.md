# redos (A04 Insecure Design): redos

As of: 2026-12-24. Maps to CWE-1333. OWASP API Security 2023: API4 (unrestricted resource consumption).

## What it is
A regular expression has a quantified group that itself contains a quantifier: `(a+)+`, `([-.\w]*[a-z])*`, `(x|y+){2,}`. Backtracking engines (Python `re`, JavaScript, Java, PCRE) try every way to split a crafted input between the inner and outer quantifier, so a 30-character string can take minutes and pin a CPU. On Node.js one request blocks the whole event loop. Automated attackers find these in email, URL and username validators and send the payload in parallel.

## Fix (change class: local)
- Rewrite without nested quantifiers. Make the inner and outer parts unable to match the same characters, or use a possessive or atomic group where the engine supports it (Java `++`, Python 3.11+ `(?>...)`, `*+`).
- Cap the input length before matching (an email is at most 254 characters).
- Use a linear-time engine for untrusted patterns or input: RE2 (`google-re2` for Python, `re2` for Node, `com.google.re2j` for Java), or Node's `--enable-experimental-regexp-engine` with the `l` flag.
- For email addresses, don't validate with a large regex: check for one `@` and a dot in the domain, then send a confirmation email.

```python
import re2                                   # pip install google-re2: linear time
EMAIL = re2.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[A-Za-z]{2,24}$")
if len(email) > 254 or not EMAIL.match(email): abort(400)
```

## Verify
Rerun the scanner. Live: send the pattern's worst case (for `^(\w+\s?)*$`, thirty `a` characters and a `!`); the response time stays flat.
