# Environment: Linux servers

Plan env: `linux`. The volatile-evidence commands are in the `lx-volatile` plan step: read-only, saving to external media, with a SHA-256 manifest at the end.

## Order of volatility

Collect in this order: memory, then live network connections, then running processes and their open files, then logged-in users, then disk. Rebooting loses everything above disk. For memory, AVML (a single static binary) or LiME, written to external storage or an evidence bucket, never to the suspect disk.

## What ARTEX leaves on Linux (Microsoft)

- `php-fpm`, `httpd`/`apache2`, `nginx` workers or Java app servers with `sh`/`bash` children.
- New `.php`/`.jsp`/`.jspx` files in web or upload directories, including ones written by `mysqld` after its general log was pointed into the web root.
- Several short-lived shells with incrementing names, because the agent fixes errors until one runs.
- Rapid reads of `/etc/shadow`, `.env`, config files, private keys and `~/.aws/credentials`. `auditd`, if configured, has these (`lx-secret-reads`).
- `curl`/`wget`/`nc` fetching a RAT, with output posted back to `webhook.site`. Reverse shells. Chisel or SoftEther tunnels.
- Persistence: cron entries, systemd units and timers, `authorized_keys` additions, `/etc/ld.so.preload`.

## What to export for `IR sweep`

Web server access logs (`/var/log/nginx/access.log*`, `/var/log/apache2/access.log*`; combined format is read directly), auth logs, auditd logs and EDR exports, all as text.

## Traps

- **Don't run tools from the suspect host's own binaries** if a rootkit is possible. Use static binaries from trusted media, or the EDR's live response.
- **Rebuild, don't clean.** Anything that ran as root could have hidden itself. Rotate every credential the host held, plus the ones it could read.
- **`nft`/`iptables` isolation is reversible** (`nft delete table inet ir`), but an attacker with root can undo it too. Prefer network isolation outside the host: a security group, an NSG, or the EDR.
