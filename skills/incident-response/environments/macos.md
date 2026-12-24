# Environment: macOS

Plan env: `macos`. Use it for developer and executive laptops. The common macOS incident is an info-stealer, not ransomware: it takes browser cookies, saved passwords, cloud and SSH credentials and crypto wallets in seconds and leaves. The damage is in the accounts the laptop could reach, so scoping and session revocation matter more than the laptop itself.

## Collect

`mac-volatile` saves processes, network connections, `launchctl` jobs, launch agent and daemon plists, background items (`sfltool dumpbtm`, which Apple documents for listing login and background items), configuration profiles, recent logins and a unified-log archive to external media, read-only. If the EDR has live response or a collection package, use that instead. Don't sign in as the user or open their browser.

## What to look for

- **Persistence:** new plists in `~/Library/LaunchAgents`, `/Library/LaunchAgents` or `/Library/LaunchDaemons`; new background items; configuration profiles nobody deployed.
- **Info-stealer signs:** an `osascript` password dialog shortly after an app was opened (stealers ask for the login password to unlock the Keychain), unsigned apps from a disk image the user downloaded, outbound connections to unfamiliar hosts right after.
- **What it could take** (`mac-stealer-scope`): browser session cookies for SSO, Microsoft 365, Google, Okta and AWS console; `~/.aws`, `~/.ssh`, `~/.kube/config`, `~/.config/gcloud`, `~/.azure`; `.npmrc` and `.git-credentials`; password-manager exports; crypto wallets.

## Contain

`mac-isolate`: network containment from the EDR console (CrowdStrike *Network contain*, SentinelOne *Disconnect from network*, Microsoft Defender *Isolate device*), or the MDM if that's all you have. Keep the Mac powered on.

At the same time, revoke the user's sessions at every identity provider (`okta-clear-sessions`, `az-revoke-user`, `gcp-user-tokens`). A stolen session cookie keeps working after a password reset.

## Eradicate and recover

Rotate everything the scope step listed (`mac-rotate`, [credential rotation](../cookbook/credential-rotation.md)), then erase and reinstall through the MDM (`mac-reimage`). Restore user files only from before the infection, scanned. Then `mac-harden`: allow only signed and notarized apps through MDM, remove local admin from daily accounts, alert on new launch agents and background items, and keep EDR in prevention mode.

Source: Apple Platform Deployment, *Manage login items and background tasks on Mac*. See [SOURCES.md](../SOURCES.md).
