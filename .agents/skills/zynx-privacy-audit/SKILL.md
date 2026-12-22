---
name: zynx-privacy-audit
description: Scan the repository and Git metadata for privacy leaks, private or self-hosted forge URLs, hardcoded credentials, local user home paths, RFC1918 private IPs, personal emails, and sensitive files. Use when preparing public GitHub syncs, reviewing PRs or docs, checking for internal host leaks, or auditing git remotes and commit author history.
---

# Zynx Privacy Audit

Run this scanner before committing, tagging, or pushing to a public repository. Rule definitions, severity policy, and remediation steps live in [REFERENCE.md](REFERENCE.md).

## Commands

### Windows (`pwsh`)

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .agents\skills\zynx-privacy-audit\scripts\check_privacy.ps1
# Treat WARN findings as failures and block private hostnames via parameter:
pwsh -NoProfile -ExecutionPolicy Bypass -File .agents\skills\zynx-privacy-audit\scripts\check_privacy.ps1 -Strict -BlockDomains "internal.example,git.private.example"
```

### Linux / macOS / Git Bash (`bash`)

```bash
bash .agents/skills/zynx-privacy-audit/scripts/check_privacy.sh
# Treat WARN findings as failures and block private hostnames via flag:
bash .agents/skills/zynx-privacy-audit/scripts/check_privacy.sh --strict --block-domains "internal.example,git.private.example"
```

Pass blocked private hostnames through `ZYNX_PRIVACY_BLOCK_DOMAINS` (comma-separated) or `-BlockDomains` / `--block-domains` so private domains never need to be stored inside the public repository.

## Workflow

1. Run `check_privacy.{ps1,sh}` across the repository (skips `.git/`, `target/`, binary content, and scanner definition files).
2. Fix every **`HIGH`** finding before pushing:
   - Remove or replace private forge/internal URLs (`http(s)://`, `ssh://`, `git@...`) targeting `.local`, `.internal`, `.lan`, `.corp`, `.home.arpa`, or any `-BlockDomains` match.
   - Scrub private keys, API tokens, hardcoded passwords, and sensitive files (`.env`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`).
   - Replace local home paths (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`) with repo-relative paths or generic placeholders.
3. Review every **`WARN`** finding:
   - Replace RFC1918 private IPs (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`) with `127.0.0.1` or RFC 5737 doc IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
   - Replace personal emails with placeholders (`example.com`) or GitHub noreply addresses (`<id>+<user>@users.noreply.github.com`) for `git config --local user.email` and commit history.
4. Re-run with `-Strict` / `--strict` before publishing a public snapshot.
