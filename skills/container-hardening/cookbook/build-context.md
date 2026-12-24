# build-context (dockerignore-missing, dockerignore-incomplete)

As of: 2026-12-24. CIS-Docker-4.10.

## What it is
`COPY . .` (or `ADD . /app`, `COPY ./ /app`) copies the whole build context into an image layer. Without a `.dockerignore`, that includes `.git` (the full history, including secrets deleted long ago), `.env` files, local keys, cloud credentials and Terraform state. Anyone who can pull the image can read all of it. This is one of the most common real-world container secret leaks.

How SCAN decides:
- The build context is the one Compose names (`build: ./app` or `build: {context: ..., dockerfile: ...}`), otherwise the Dockerfile's directory.
- It looks for `<Dockerfile>.dockerignore` next to the Dockerfile (BuildKit's per-Dockerfile ignore file), then `.dockerignore` at the context root.
- No ignore file: **high** when the context really holds `.git`, `.env*`, keys or credentials (the message lists them), medium otherwise. An ignore file that misses files that exist in the context: `dockerignore-incomplete`, listing what would be copied.
- The ignore file is matched the way Docker does: `**`, `*`, `?`, `!` exceptions, last match wins.

## Fix (change class: local + key)
Start from an allow list when you can: ignore everything, then re-include what the image needs.
```gitignore
# .dockerignore
*
!src/
!package.json
!package-lock.json
```
Or a deny list (what `MKPATCH --suggest` writes):
```gitignore
.git
**/.env
**/.env.*
!**/.env.example
**/*.pem
**/*.key
**/id_rsa*
**/.npmrc
**/.aws
**/.ssh
**/.kube
**/secrets
**/*.tfstate*
**/node_modules
```
- Prefer copying exactly what's needed (`COPY package*.json ./`, then `COPY src/ ./src/`) to `COPY . .`.
- If an image was already built from a context with secrets in it, rotate them and delete the image tags. A `.dockerignore` added now doesn't clean the old layers.

## Verify
Rerun SCAN. Build, then check that the files are gone: `docker run --rm --entrypoint sh <image> -c 'ls -la /app; ls -la /app/.git'` (or `docker save <image> | tar -t` for distroless images).
