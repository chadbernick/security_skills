# Under attack: committed keys, stored ciphertext, a suspected downgrade

As of: 2026-12-27
Bucket: signing-root

Local addition (not upstream). Most of a post-quantum migration is planned work. Three cases are not: a private key or age identity in the repo, secrets in git wrapped to classical recipients when the repo has leaked, and a host you own that negotiates classical key exchange when nothing in its config explains it. Run `scan.py --mode urgent`, then `report.py --incident-handoff FILE` and open a case with the incident-response skill (`ir.py open ... --from-handoff FILE`).

## Detect

- `private-key-committed`: a PEM private key block with a body, or an `AGE-SECRET-KEY-` identity. The scanner reports file and line only.
- `ciphertext-classical-recipient`, `sealed-secret-rsa`, `jwe-classical`: ciphertext that anyone with a copy of the repo has, wrapped with X25519, RSA or ECDH.
- An "unexpected classical endpoint" lead in the handoff: `probe.py --probe --owner you` saw your host refuse the hybrid-only offer, and no repo finding names that host.

## Check

- For a key: is it used anywhere (a certificate's key, a deploy key, a signing key)? Ask the owner. Don't open the file to look.
- For ciphertext: was the repo ever public, forked, mirrored or cloned onto machines you don't control? The git host's audit log answers it.
- For the endpoint: run `probe.py --probe` again from another network. A TLS-inspecting proxy or middlebox in the path can strip the hybrid; so can a load balancer that was changed outside the repo.

## Fix

1. `key` Rotate the key or identity with its owner, then remove it from history (`git filter-repo`), and treat every clone as holding the old one. Removing it from the tip is not enough.
2. `key` Rotate the secrets themselves, then re-encrypt to post-quantum recipients (cookbook/sops.md, cookbook/age.md). Re-encrypting the old values does nothing for copies already taken.
3. `remote` For the endpoint: find what changed (load balancer policy, proxy, CDN) and restore the hybrid; keep the probe output as evidence for the case.

## Verify

`scan.py --mode urgent` is clean, the git host shows the history rewrite, and `probe.py --probe` shows `pq` for the endpoint from two networks.

## Quiet failures

- A key deleted from the tip but still in history, tags or forks.
- CI caches and artifacts that hold the decrypted secrets.
