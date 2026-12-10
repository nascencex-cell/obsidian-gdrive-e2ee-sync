# Obsidian Community Plugin Submission Guide (`encrypted-drive-sync`)

This checklist covers everything required to publish **Encrypted Drive Sync** (`encrypted-drive-sync`) to the official Obsidian Community Plugin directory via the **Obsidian Developer Portal (`https://community.obsidian.md`)**.

> **Note on Submission Workflow**: Obsidian retired direct Pull Requests to `obsidianmd/obsidian-releases` (`community-plugins.json` is now mirrored automatically from `https://community.obsidian.md` on an hourly schedule). New plugins are submitted through [community.obsidian.md](https://community.obsidian.md).

---

## 1. Pre-Submission Checklist (Verified for `1.0.3`)

- [x] **Public GitHub repository**: [`nascencex-cell/obsidian-gdrive-e2ee-sync`](https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync) with `README.md`, `LICENSE` (MIT), `manifest.json`, and `versions.json`.
- [x] **`manifest.json`** complies with all Obsidian Community Plugin rules:
  - `"id": "encrypted-drive-sync"` (pure `[a-z-]`, no digits, no `"obsidian"`, confirmed unique across all listed plugins).
  - `"name": "Encrypted Drive Sync"` (no `"obsidian"`, no trailing `"Plugin"`, confirmed unique).
  - `"version": "1.0.3"` (strict SemVer, matches `package.json` `"version"`).
  - `"minAppVersion": "1.14.0"` (present in `versions.json`: `{"1.0.1": "1.5.0", "1.0.2": "1.14.0", "1.0.3": "1.14.0"}`; uses Obsidian 1.13+/1.14 declarative `PluginSettingTab#getSettingDefinitions()` settings search API and `DataAdapter#appendBinary`).
  - `"description"` is 126 characters (`<= 250`) and ends with a period (`.`).
  - `"author": "nascencex-cell"` and `"authorUrl": "https://github.com/nascencex-cell"`.
  - `"isDesktopOnly": false` (mobile-safe: pure `DataAdapter` cross-platform chunked I/O, zero `fetch()`, zero `WebAssembly`, zero `require()`, zero top-level Node/Electron imports).
- [x] **GitHub Release `1.0.3`** published (exact tag `1.0.3`, **without** a `v` prefix) with SLSA build provenance attestations (`actions/attest-build-provenance@v4`) and standalone assets attached:
  1. `main.js`
  2. `manifest.json`
  3. `styles.css`
  Release URL: <https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync/releases/tag/1.0.3>
- [x] **Automated lint, tests & build**: `npm run typecheck`, `npm run lint` (`eslint-plugin-obsidianmd` with `--max-warnings 0`), `npm test`, and `npm run build` pass cleanly.

---

## 2. Submit via `community.obsidian.md` (3 Steps)

1. Open **[https://community.obsidian.md](https://community.obsidian.md)** and sign in with your **Obsidian account**.
2. Link your GitHub account (**`nascencex-cell`**) in your dashboard profile so Obsidian can verify repository ownership.
3. Go to **Plugins → New plugin** (or **Submit a plugin**) and enter:
   - **Repository**: `nascencex-cell/obsidian-gdrive-e2ee-sync` (`https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync`)
   - **Tested platforms**: Check `Windows` (plus any additional platforms you personally verify via BRAT).

After initial approval, future updates only require pushing a new GitHub tag (e.g., `1.0.3` without `v`) matching `manifest.json` — `.github/workflows/release.yml` automatically runs typecheck, unit tests, `npm run lint`, builds the bundle, attests build provenance (`actions/attest-build-provenance@v4`), and publishes the release assets.

---

## 3. Ready-to-Paste Summary & Disclosures

```markdown
### Plugin summary

**Encrypted Drive Sync** (`1.0.3`, `minAppVersion: 1.14.0`) synchronizes Obsidian vaults (notes and large attachments) directly with the user's own Google Drive account using OAuth 2.0 (BYO Google Cloud credentials), supporting:
- Switchable **Post-Quantum Hybrid (`ML-KEM-1024 + X25519 + AES-256-GCM + HKDF-SHA-384 + Argon2id`)** with zero-upload passphrase rotation, **Classic E2EE (`AES-256-GCM`)** (both with optional deterministic filename encryption), and **Plaintext** storage modes, plus live vault migration.
- 256 KiB-aligned resumable chunked uploads (`HTTP 308`), `.ogdpart` resumable downloads, pure `DataAdapter` cross-platform chunked I/O (`DataAdapter#appendBinary` staged writes + single-active-file slice cache), and transport-drop exponential backoff retries via Obsidian's `requestUrl` (no `fetch()`, no `require("fs")`, no top-level Node/Electron imports).
- Obsidian 1.14 declarative settings (`PluginSettingTab#getSettingDefinitions()`) for full global settings search indexing, optional Sync on startup and timeout-bounded Sync before quit (`workspace.on("quit")` / mobile background flush), optimistic concurrency control (`ETag` / `If-Match` / `headRevisionId` CAS check), zero-bandwidth cloud & local rename/move tracking, and three-way offline conflict-safe sync across multiple devices (`keep-both`, `newer-wins`, `local-wins`, `remote-wins`).
- Unconditional `Vault#configDir`-aware exclusion of the plugin's own credentials folder (`<configDir>/plugins/encrypted-drive-sync/**`), `.ogd-keyring.json`, `*.ogdtmp`, `*.ogdpart`, and `.git/**`.

### Network / external services disclosure

- **External HTTPS endpoints**: Connects solely to Google OAuth 2.0 (`https://oauth2.googleapis.com`) and Google Drive API v3 (`https://www.googleapis.com/drive/v3`, `https://www.googleapis.com/upload/drive/v3`) via Obsidian's `requestUrl` using the user's own Google Cloud OAuth Client ID.
- **Desktop PKCE loopback OAuth redirect**: On desktop (`Platform.isDesktop`) when the user selects **Desktop browser loopback (PKCE)** and clicks **Sign in**, the plugin temporarily binds a local HTTP loopback listener on `http://127.0.0.1:<ephemeral-port>/callback` solely to receive the OAuth 2.0 authorization code redirect from the user's local browser, and closes the listener immediately once the callback arrives (or times out). On mobile, sign-in uses either Google's OAuth Device Code flow or manual PKCE callback URL/code paste.
- **Zero third-party services**: There are no third-party relay servers, developer-operated backends, user accounts, telemetry, or analytics.
```
