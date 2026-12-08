# Obsidian Community Plugin Submission Guide (`encrypted-drive-sync`)

This checklist covers everything required to publish **Encrypted Drive Sync** (`encrypted-drive-sync`) to the official Obsidian Community Plugin directory via the **Obsidian Developer Portal (`https://community.obsidian.md`)**.

> **Note on Submission Workflow**: Obsidian retired direct Pull Requests to `obsidianmd/obsidian-releases` (`community-plugins.json` is now mirrored automatically from `https://community.obsidian.md` on an hourly schedule). New plugins are submitted through [community.obsidian.md](https://community.obsidian.md).

---

## 1. Pre-Submission Checklist (Verified for `1.0.1`)

- [x] **Public GitHub repository**: [`nascencex-cell/obsidian-gdrive-e2ee-sync`](https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync) with `README.md`, `LICENSE` (MIT), `manifest.json`, and `versions.json`.
- [x] **`manifest.json`** complies with all Obsidian Community Plugin rules:
  - `"id": "encrypted-drive-sync"` (pure `[a-z-]`, no digits, no `"obsidian"`, confirmed unique across all 11,421 listed plugins).
  - `"name": "Encrypted Drive Sync"` (no `"obsidian"`, no trailing `"Plugin"`, confirmed unique).
  - `"version": "1.0.1"` (strict SemVer, matches `package.json` `"version"`).
  - `"minAppVersion": "1.5.0"` (present in `versions.json`: `"1.0.1": "1.5.0"`).
  - `"description"` is 126 characters (`<= 250`) and ends with a period (`.`).
  - `"author": "nascencex-cell"` and `"authorUrl": "https://github.com/nascencex-cell"`.
  - `"isDesktopOnly": false` (mobile-safe: zero `fetch()`, zero `WebAssembly`, zero top-level Node/Electron imports).
- [x] **GitHub Release `1.0.1`** published (exact tag `1.0.1`, **without** a `v` prefix) with standalone assets attached:
  1. `main.js`
  2. `manifest.json`
  3. `styles.css`
  Release URL: <https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync/releases/tag/1.0.1>
- [x] **Automated tests & build**: `npm run typecheck`, `npm test` (80/80), and `npm run build` pass cleanly.

---

## 2. Submit via `community.obsidian.md` (3 Steps)

1. Open **[https://community.obsidian.md](https://community.obsidian.md)** and sign in with your **Obsidian account**.
2. Link your GitHub account (**`nascencex-cell`**) in your dashboard profile so Obsidian can verify repository ownership.
3. Go to **Plugins → New plugin** (or **Submit a plugin**) and enter:
   - **Repository**: `nascencex-cell/obsidian-gdrive-e2ee-sync` (`https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync`)
   - **Tested platforms**: Check `Windows` (plus any additional platforms you personally verify via BRAT).

After initial approval, future updates only require pushing a new GitHub tag (e.g., `1.0.1` without `v`) matching `manifest.json` — `.github/workflows/release.yml` automatically builds and publishes the release assets.

---

## 3. Ready-to-Paste Summary & Disclosures

```markdown
### Plugin summary

**Encrypted Drive Sync** synchronizes Obsidian vaults (notes and large attachments) directly with the user's own Google Drive account using OAuth 2.0 (BYO Google Cloud credentials), supporting:
- Switchable **Post-Quantum Hybrid (`ML-KEM-1024 + X25519 + AES-256-GCM + HKDF-SHA-384 + Argon2id`)** with zero-upload passphrase rotation, **Classic E2EE (`AES-256-GCM`)** (both with optional deterministic filename encryption), and **Plaintext** storage modes, plus live vault migration.
- 256 KiB-aligned resumable chunked uploads (`HTTP 308`), `.ogdpart` resumable downloads, and transport-drop exponential backoff retries via Obsidian's `requestUrl` (no `fetch()`, no top-level Node/Electron imports).
- Optimistic concurrency control (`ETag` / `If-Match` / `headRevisionId` CAS check), zero-bandwidth cloud & local rename/move tracking, and three-way offline conflict-safe sync across multiple devices (`keep-both`, `newer-wins`, `local-wins`, `remote-wins`).
- Unconditional exclusion of the plugin's own credentials folder (`.obsidian/plugins/encrypted-drive-sync/**`), `.ogd-keyring.json`, `*.ogdtmp`, `*.ogdpart`, and `.git/**`.

### Network / external services disclosure

This plugin connects solely to Google OAuth 2.0 (`https://oauth2.googleapis.com`) and Google Drive API v3 (`https://www.googleapis.com/drive/v3`, `https://www.googleapis.com/upload/drive/v3`) using the user's own Google Cloud OAuth Client ID. There are no third-party relay servers, accounts, telemetry, or analytics.
```
