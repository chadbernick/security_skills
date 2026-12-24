# secrets (secret-in-image, secret-build-arg, secret-file-in-image, secret-in-env, env-file-committed, secret-manifest-committed, secret-in-configmap)

As of: 2026-12-24. CIS-Docker-4.10; CIS-K8s-5.4.1, 5.4.2.

## What it is
| Rule | Where the secret ends up |
| --- | --- |
| secret-in-image | a Dockerfile `ENV`/`ARG` value: every image layer, `docker history`, every registry the image is pushed to |
| secret-build-arg | `ARG TOKEN` used by `RUN`: the value passed with `--build-arg` is recorded in the image history |
| secret-file-in-image | `COPY id_rsa`, `.env`, `*.pem`, `credentials.json`: the layer keeps it even if a later `RUN rm` deletes it (`docker save` and `tar x` recover it) |
| secret-in-env | Compose `environment:` or a Kubernetes `env.value`: the file, `docker inspect`, `kubectl get -o yaml`, `/proc/<pid>/environ`, crash dumps and APM agents |
| env-file-committed | the `env_file:` a service loads is in git |
| secret-manifest-committed | a Kubernetes `Secret` with `data`/`stringData` in git; base64 is encoding |
| secret-in-configmap | a password or key in a `ConfigMap`, which isn't access-controlled like a Secret |

What isn't a finding: values that reference a secret instead of holding one: `${VAR}`, `$(VAR)`, `{{ .Values.x }}`, a path (`DB_PASSWORD_FILE=/run/secrets/db`), a URL without a password, booleans and placeholders (`changeme`, `<...>`, `example`). Names that describe a setting (`AUTH_PROVIDER`, `TOKEN_TTL`, `SECRET_KEY_PATH`) aren't secrets either. A value in a known token format (`sk_live_…`, `AKIA…`, `ghp_…`, a private key header) or a URL with a password (`postgres://u:p@db`) is reported whatever the name.

Report the location and the key name, never the value. SCAN redacts values in every output.

## Fix (change class: local + key)
1. **Rotate first.** A committed secret is a leaked secret, and so is one baked into a pushed image. Check the provider's audit log for use since the commit.
2. Remove it from the file. For images, rebuild and delete the old tags from the registry.
3. Inject it at the right time:
   - Build time: `RUN --mount=type=secret,id=npm,target=/root/.npmrc npm ci` (BuildKit), with `docker build --secret id=npm,src=$HOME/.npmrc`. Never `ARG`. SSH keys for private repos: `RUN --mount=type=ssh`.
   - Compose: `secrets:` mounted as files at `/run/secrets/<name>`, read via `*_FILE` variables.
   - Kubernetes: `valueFrom.secretKeyRef`, or better a Secret mounted as a volume (CIS-K8s-5.4.1). Keep the values out of git with External Secrets, the Secrets Store CSI driver, Sealed Secrets or SOPS.
```yaml
services:
  app:
    environment: { DB_PASSWORD_FILE: /run/secrets/db_password }
    secrets: [db_password]
secrets:
  db_password: { file: ./secrets/db_password }   # in .gitignore
```

## Verify
Rerun SCAN (and `--tools` for history-aware checks). `docker history --no-trunc <image>` and `docker inspect <ctr>` show no value; `git log -p -- <file>` shows when it entered history, which tells you how long it was exposed.
