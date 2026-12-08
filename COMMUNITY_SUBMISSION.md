# Obsidian Community Plugin Submission Guide (`gdrive-e2ee-sync`)

This checklist covers everything required to publish **Drive E2EE Sync** (`gdrive-e2ee-sync`) to the official Obsidian Community Plugin directory (`obsidianmd/obsidian-releases`).

---

## 1. Pre-Release Repository Checklist

Verify every item before creating your first GitHub release:

- [ ] **Public GitHub repository** created (for example: `nascencex-cell/obsidian-gdrive-e2ee-sync`) with a clear `README.md` and `LICENSE` (MIT).
- [ ] **`manifest.json`** complies with all Obsidian Community Plugin rules:
  - `"id": "gdrive-e2ee-sync"` (lowercase alphanumeric + hyphens; does **not** contain `"obsidian"`).
  - `"name": "Drive E2EE Sync"` (does **not** contain `"obsidian"` and does **not** end with `"Plugin"`).
  - `"version": "1.0.0"` (strict SemVer, matches `package.json` `"version"`).
  - `"minAppVersion": "1.5.0"` (present in `versions.json`).
  - `"description"` is under 250 characters and ends with a period (`.`).
  - `"author"` and `"authorUrl"` updated with your real GitHub name/profile URL before submission.
  - `"isDesktopOnly": false` (verified mobile-safe: zero `fetch()`, zero top-level Node/Electron imports).
- [ ] **`versions.json`** maps `"1.0.0": "1.5.0"`.
- [ ] **Settings UI** uses `new Setting(containerEl).setName("...").setHeading()` in sentence case with zero `<h1>`/`<h2>`/`<h3>` elements.
- [ ] **Security & Lifecycle**:
  - All intervals/events/protocol handlers are registered via `registerInterval`, `registerEvent`, and `registerObsidianProtocolHandler`, and active transfers abort cleanly in `onunload()`.
  - No `innerHTML` / unsafe DOM injection; no OAuth secrets, tokens, or passphrases logged to console.
  - `.obsidian/plugins/gdrive-e2ee-sync/**` is unconditionally excluded from vault sync.
- [ ] **Verification suite passes locally**:
  ```powershell
  npm ci
  npm run typecheck
  npm test
  npm run build
  ```

---

## 2. Publish GitHub Release `1.0.0` (Exact Tag Format)

> **Important**: Obsidian's plugin installer requires the GitHub Release tag to **exactly match** `"version"` in `manifest.json` — **WITHOUT a leading `v` prefix** (use `1.0.0`, **NOT** `v1.0.0`).

```powershell
git tag 1.0.0
git push origin 1.0.0
```

The included `.github/workflows/release.yml` workflow will automatically run `npm ci`, `npm run typecheck`, `npm test`, and `npm run build`, then publish GitHub Release `1.0.0` with all three required release assets attached at the top level:

1. `main.js`
2. `manifest.json`
3. `styles.css`

Confirm all three assets appear directly under **Assets** on your GitHub Release `1.0.0` page before opening the PR.

---

## 3. Submit PR to `obsidianmd/obsidian-releases`

1. Fork [`obsidianmd/obsidian-releases`](https://github.com/obsidianmd/obsidian-releases).
2. Edit **`community-plugins.json`** and append this entry to the **end** of the JSON array (matching your `manifest.json`):

```json
  {
    "id": "gdrive-e2ee-sync",
    "name": "Drive E2EE Sync",
    "author": "nascencex-cell",
    "description": "Sync vault notes and large attachments with Google Drive using optional end-to-end encryption and resumable chunked transfers.",
    "repo": "nascencex-cell/obsidian-gdrive-e2ee-sync"
  }
```

3. Validate `community-plugins.json` is valid JSON (no trailing comma, exact match with `manifest.json`).
4. Open a Pull Request titled `Add plugin: Drive E2EE Sync` using the template below.

---

## 4. Pull Request Description Template

```markdown
# I am submitting a new Community Plugin

- [x] I have attested that I have read and followed the [Plugin Guidelines](https://docs.obsidian.md/Plugins/Releasing/Plugin+guidelines) and [Submission Requirements](https://docs.obsidian.md/Plugins/Releasing/Submission+requirements+for+plugins).
- [x] I have tested the plugin on both desktop and mobile (`isDesktopOnly: false`).
- [x] I have verified that the latest release tag (`1.0.0`) matches `manifest.json` exactly (no `v` prefix) and includes `main.js`, `manifest.json`, and `styles.css`.

### Plugin summary

**Drive E2EE Sync** synchronizes Obsidian vaults (notes and large attachments) directly with the user's own Google Drive account using OAuth 2.0 (BYO Google Cloud credentials), supporting:
- Switchable **Post-Quantum Hybrid (`ML-KEM-1024 + X25519 + AES-256-GCM + HKDF-SHA-384 + Argon2id`)** with zero-upload passphrase rotation, **Classic E2EE (`AES-256-GCM`)** (both with optional deterministic filename encryption), and **Plaintext** storage modes, plus live vault migration.
- 256 KiB-aligned resumable chunked uploads (`HTTP 308`), `.ogdpart` resumable downloads, and transport-drop exponential backoff retries via Obsidian's `requestUrl` (no `fetch()`, no top-level Node/Electron imports).
- Optimistic concurrency control (`ETag` / `If-Match` / `headRevisionId` CAS check), zero-bandwidth cloud & local rename/move tracking, and three-way offline conflict-safe sync across multiple devices (`keep-both`, `newer-wins`, `local-wins`, `remote-wins`).
- Unconditional exclusion of the plugin's own credentials folder (`.obsidian/plugins/gdrive-e2ee-sync/**`), `.ogd-keyring.json`, `*.ogdtmp`, `*.ogdpart`, and `.git/**`.

### Network / external services disclosure

This plugin connects solely to Google OAuth 2.0 (`https://oauth2.googleapis.com`) and Google Drive API v3 (`https://www.googleapis.com/drive/v3`, `https://www.googleapis.com/upload/drive/v3`) using the user's own Google Cloud OAuth Client ID. There are no third-party relay servers, accounts, telemetry, or analytics.
```
