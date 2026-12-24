# password-hashing (A02 Cryptographic Failures): weak-password-hash, weak-hash-algorithm

As of: 2026-12-24. Maps to CWE-916 (password hash with insufficient effort), CWE-328 (weak hash).

## What it is
Passwords hashed with MD5 or SHA-1 (fast, often unsalted) are cracked in bulk after a database leak. Each stolen hash becomes a plaintext password that is reused elsewhere.

## Fix (change class: local)
Use a slow, salted password hash and migrate on login.

```php
$hash = password_hash($password, PASSWORD_ARGON2ID);   // verify with password_verify()
```
```python
from argon2 import PasswordHasher; ph = PasswordHasher(); h = ph.hash(pw)   # or bcrypt / scrypt
```
```js
const hash = await argon2.hash(password);               // or bcrypt with cost >= 12
```
```java
// Spring Security: new Argon2PasswordEncoder(...) or BCryptPasswordEncoder(12)
```
- Migrate without a forced reset: on successful login with a legacy hash, re-hash with the new algorithm and store it; or wrap (`argon2(md5(pw))`) and upgrade as users log in.
- `weak-hash-algorithm` (medium) is a prompt to check usage: MD5/SHA-1 is acceptable for non-security checksums and ETags, not for passwords, signatures, tokens or integrity against an attacker. Use SHA-256 or better there.

## Verify
Rerun the scanner. Stored hashes begin with `$argon2` or `$2b$`.

## Lab
DVWA stores MD5 password hashes; the red-team agent dumped them through SQL injection and `5f4dcc3b5aa765d61d8327deb882cf99` is `password`.
