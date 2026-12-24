# supply-chain (pipe-to-shell, add-remote-url, add-local-archive)

As of: 2026-12-24. CIS-Docker-4.9.

## What it is
- **pipe-to-shell (medium):** a downloaded script runs at build time with no integrity check. SCAN reads every form: `curl … | sh`, `| /bin/bash`, `| sudo -E bash -`, `| dash`, `| python3`, `sh -c "$(curl …)"`, `bash <(curl …)`, `eval "$(wget …)"`, including inside heredocs and after comments in a continued `RUN`. If the server, the CDN or the network path is compromised, so is every image you build.
- **add-remote-url (low):** `ADD https://…` downloads a file without checking it.
- **add-local-archive (low):** `ADD app.tar.gz /opt/` extracts the archive automatically. A crafted archive (absolute paths, `../`, symlinks) can write outside the target, and a reviewer reading `ADD` may not expect extraction.

## Fix (change class: local)
```dockerfile
# download, verify a pinned digest, then run
RUN curl -fsSLo /tmp/install.sh https://get.example.com/v1.2.3/install.sh \
 && echo "<sha256>  /tmp/install.sh" | sha256sum -c - \
 && sh /tmp/install.sh && rm /tmp/install.sh
# or let BuildKit verify it
ADD --checksum=sha256:<digest> https://example.com/tool-v1.2.3.tar.gz /tmp/
# local archives: copy, then extract explicitly
COPY vendor.tar.gz /tmp/
RUN tar -xzf /tmp/vendor.tar.gz -C /opt --no-same-owner && rm /tmp/vendor.tar.gz
```
- Pin the version in the URL; never fetch a floating "latest".
- Prefer the distro package manager with pinned versions, or a multi-stage build that copies a verified binary from an official image (`COPY --from=golang:1.22@sha256:… /usr/local/go /usr/local/go`).

## Verify
Rerun SCAN. Rebuild with `--no-cache` and compare the result with the previous image's SBOM (`syft <image>`).
