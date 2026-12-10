# Encrypted Drive Sync for Obsidian

[English](#english) | [中文说明](#中文说明)

---

## English

**Encrypted Drive Sync** (`v1.0.3`, requires Obsidian `1.14.0+`) synchronizes your Obsidian vault—from lightweight Markdown notes to multi-gigabyte media attachments—directly with your own **Google Drive** (including 2 TB / 5 TB / 20 TB Google One storage plans) across **Windows, macOS, Linux, iOS, and Android**, with **switchable Post-Quantum Hybrid Encryption (`ML-KEM-1024 + X25519 + AES-256-GCM`)**, **Classic E2EE (`AES-256-GCM`)**, or **Plaintext** storage.

### Key Features

- **Cross-Platform Mobile & Desktop (`isDesktopOnly: false`, `minAppVersion: 1.14.0`)**: Runs natively on Windows, macOS, Linux, iOS, and Android using Obsidian's built-in `requestUrl`, pure `DataAdapter` chunked file I/O, Obsidian 1.14 declarative settings search (`PluginSettingTab#getSettingDefinitions()`), standard WebCrypto APIs (`window.crypto`), and pure-JavaScript audited `@noble` post-quantum cryptography—zero top-level Node/Electron dependencies, zero WASM, and zero `fetch()` calls.
- **3 Switchable Storage Modes (Post-Quantum Hybrid ↔ Classic E2EE ↔ Plaintext)**:
  - **Post-Quantum Hybrid (`pqc`, `OGDV2`, default)**: Zero-knowledge `ML-KEM-1024` (NIST FIPS 203) + `X25519` hybrid KEM per file, combined via `HKDF-SHA-384` into per-file `AES-256-GCM` STREAM frames (`256 KiB`-aligned). Your vault's post-quantum secret keyring (`.ogd-keyring.json`) is wrapped locally with **Argon2id** (`m=19456 KiB, t=2, p=1`) + `AES-256-GCM` AAD bound to your public keys, and supports **zero-upload passphrase rotation** (re-wraps only `.ogd-keyring.json` without re-uploading any notes or attachments!).
  - **Classic End-to-End Encrypted (`e2ee`, `OGDV1`)**: Zero-knowledge `OGDV1` STREAM encryption derived locally via PBKDF2-HMAC-SHA256 (`210,000` iterations) + per-file HKDF-SHA256 keys.
  - **Plaintext Mode (`plain`)**: Stores notes and attachments as standard readable files directly in Google Drive.
  - **Optional Filename Encryption & Live Mode Migration**: Both `pqc` and `e2ee` support deterministic `.ogd` filename encryption. Switch any existing remote vault cleanly between `pqc`, `e2ee`, and `plain` (or toggle filename encryption) in one click via **Migrate remote vault**.
- **Built for Large Files & Multi-TB Google Drive (20 TB+)**:
  - **256 KiB-aligned Resumable Chunked Uploads & `.ogdpart` Resumable Downloads**: Supports configurable `2 MiB`, `4 MiB`, `8 MiB`, or `16 MiB` chunks aligned to Google Drive's `262,144`-byte boundary (`HTTP 308` upload resume via `Content-Range: bytes */total`). Interrupted downloads are staged in excluded `.ogdpart` partial files with persisted chunk progress so the next sync resumes from the last completed chunk instead of restarting from byte 0 (and automatically cleans up on cryptographic/integrity mismatch).
  - **Deterministic Resumable E2EE**: Persists resumable upload session state (`fileSalt` + `ivPrefix`) so an interrupted multi-gigabyte encrypted upload resumes cleanly without restarting from byte 0.
  - **Network-Drop Exponential Backoff Retry**: Automatically retries transient network drops, timeouts, and `HTTP 429/5xx` responses with exponential backoff and upload offset resynchronization.
  - **0-Byte Cloud & Local Rename / Move Tracking**: Tracks Obsidian rename events and matches unchanged file hashes (including moves done while Obsidian was closed) to execute remote metadata moves (`moveRemoteFile`) and local renames with **zero bytes re-uploaded or re-downloaded**.
  - **Pure `DataAdapter` Cross-Platform Chunked I/O & Mobile Safety Guard**: Performs staged streaming writes via `DataAdapter#appendBinary` and bounded single-active-file slice caching across desktop and mobile without direct Node `fs` calls, while skipping oversized files on mobile using a configurable `Mobile max file size (MB)` threshold (default `150 MB`, `0` = unlimited).
- **Conflict-Safe Multi-Device Offline & Online Sync**:
  - Designed for both **4+ offline devices** and **simultaneous online edits**: uses three-way reconciliation (**Local vs. Local Sync Index vs. Google Drive**) paired with **ETag (`If-Match`) + revision CAS pre-flight guards** so concurrent online overwrites (`HTTP 412` / revision mismatch) automatically pivot into conflict preservation with zero silent overwrites.
  - Default **`keep-both`** conflict resolution preserves local edits as `<name>.conflict-<deviceId>-<timestamp>.<ext>` and syncs the copy to Google Drive so every device sees both versions with **zero data loss**. Also supports `newer-wins`, `local-wins`, and `remote-wins`.
- **Automatic Lifecycle Sync (Startup, Pre-Quit & Background)**:
  - Optional **Sync on startup** runs a silent sync automatically as soon as Obsidian finishes loading (with optional **Remember passphrase** for unattended encrypted vaults).
  - Optional **Sync before quit** flushes unsynced edits via Obsidian's `workspace.on("quit")` lifecycle hook on desktop (with a configurable `3–120s` **Quit sync timeout** so Obsidian never hangs on exit) and on `visibilitychange` when backgrounding on mobile.
- **Privacy & Safety Defaults**:
  - `<configDir>/plugins/encrypted-drive-sync/**` (respecting custom `Vault#configDir`, e.g. `.obsidian/plugins/encrypted-drive-sync/**` containing OAuth tokens, client secret, and saved passphrase), `.git/**`, `.ogd-keyring.json`, `*.ogdtmp`, and `*.ogdpart` are **unconditionally excluded** from user-file sync.
  - Remote key-check verification (`PassphraseMismatchError`) stops immediately before modifying any local or remote file if a wrong passphrase is entered on a new device.

---

### Step-by-Step Free Google Cloud OAuth Setup (No CASA Audit Required)

Using your own Google Cloud OAuth credentials in **Testing** mode lets you connect your full personal Google Drive quota (including 20 TB Google One plans) **for free**, without paying for Google's CASA security verification.

#### 1. Create a Google Cloud Project & Enable Drive API

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a new project (for example, `Obsidian Drive Sync`).
2. Go to **APIs & Services → Library**.
3. Search for **Google Drive API** and click **Enable**.

#### 2. Configure the OAuth Consent Screen (Testing Mode + Test Users)

1. Go to **APIs & Services → OAuth consent screen** (or **Google Auth Platform → Branding / Audience**).
2. Choose **External** (or **Internal** if you use a paid Google Workspace organization account—Internal tokens do not expire every 7 days).
3. Fill in the required App name (e.g. `Obsidian Drive Sync`) and your email address, then save.
4. Under **Scopes** (Data Access), add:
   - `https://www.googleapis.com/auth/drive.file` (**recommended**: grants access only to folders/files created by this app), or
   - `https://www.googleapis.com/auth/drive` (optional: if you need to sync an existing folder created outside this plugin).
5. **Crucial step**: Leave Publishing Status in **Testing** (do **not** click "Publish App"). Go to **Audience / Test users → Add users**, and add your own Google account email address.
   > **Note**: In Google's Testing mode, refresh tokens expire after 7 days and you simply click **Re-authenticate** in plugin settings to renew them in a few seconds. You never need a CASA audit while staying in Testing mode with your own Test user.

#### 3. Create OAuth 2.0 Client IDs

Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:

- **For Desktop (Windows / macOS / Linux) — PKCE Loopback or Manual**:
  1. Select Application type: **Desktop app**.
  2. Name it e.g. `Obsidian Desktop` and click **Create**.
  3. Copy the **Client ID** and **Client secret** into plugin settings.
  4. Select Sign-in method: **Desktop browser loopback (PKCE)** (or **Manual callback URL or code (PKCE)** if you prefer pasting the redirected URL).
- **For Mobile (iOS / Android) — Device Code Flow (Recommended)**:
  1. Click **Create Credentials → OAuth client ID** again.
  2. Select Application type: **TVs and Limited Input devices**.
  3. Name it e.g. `Obsidian Mobile Device Code` and click **Create**.
  4. Copy that **Client ID** and **Client secret** into your iOS/Android Obsidian plugin settings.
  5. Set Drive access scope to **`drive.file`** (supported cleanly by Google's Device Code flow) and Sign-in method to **Device code (recommended for mobile)**.
  6. Tap **Sign in**—the plugin shows an 8-character code and verification link you can approve in Safari/Chrome on the same phone or on another device!

> **Tip**: You can also use the **Desktop app** Client ID on mobile with **Manual callback URL or code (PKCE)** if you only want one Client ID: open the sign-in link in your mobile browser, approve it, copy the `http://127.0.0.1:...` URL from the address bar (ignoring the localhost error page), and paste it back into Obsidian.

---

### Storage Modes: Post-Quantum Hybrid (`pqc`) vs. Classic E2EE (`e2ee`) vs. Plaintext (`plain`)

| Feature | Post-Quantum Hybrid (`pqc`, `OGDV2`) | Classic E2EE (`e2ee`, `OGDV1`) | Plaintext (`plain`) |
| --- | --- | --- | --- |
| Cipher & Key Exchange | **ML-KEM-1024 + X25519 + AES-256-GCM + HKDF-SHA-384** | AES-256-GCM + HKDF-SHA-256 | None |
| Passphrase KDF | **Argon2id** (memory-hard) | PBKDF2-HMAC-SHA256 (`210k`) | None |
| Harvest-now, decrypt-later quantum resistance | **Yes (NIST FIPS 203 ML-KEM-1024)** | Classical only | No |
| Zero-upload passphrase rotation | **Yes** (re-wraps `.ogd-keyring.json` only) | Requires re-upload | N/A |
| View/edit files directly in Google Drive web/app | No (`OGDV2` binary format) | No (`OGDV1` binary format) | **Yes** |
| Optional filename encryption (`.ogd`) | **Yes** (HKDF-SHA-384 SIV) | **Yes** (HMAC-SHA-256 SIV) | No |
| 256 KiB-aligned resumable multi-GB transfers | **Yes** (persists KEM header only, zero DEK on disk) | **Yes** | **Yes** |

#### Zero-Upload Passphrase Rotation (Post-Quantum Hybrid Mode)

In **`pqc`** mode, every file is encapsulated to your vault's public `ML-KEM-1024 + X25519` keypair stored inside `.ogd-keyring.json`, while the secret keys are wrapped under your Argon2id passphrase. To change your passphrase:

1. Open **Settings → Drive E2EE Sync → Encryption and privacy** and click **Change passphrase** (or run the command **Rotate post-quantum encryption passphrase**).
2. Enter your current passphrase and new passphrase.
3. The plugin re-wraps and uploads **only `.ogd-keyring.json`**—even if you have terabytes of encrypted attachments in Google Drive, **zero user files are re-uploaded**.
4. Enter the new passphrase on your other devices on their next sync.

#### How to Switch Encryption Modes Safely Across Devices

1. Run **Sync vault now** on your primary desktop device so your local vault has the latest version of every file.
2. Open **Settings → Drive E2EE Sync → Encryption and privacy** and click **Migrate remote vault** (or run the command **Switch or migrate encryption mode**).
3. Choose the target storage mode (`Post-quantum hybrid`, `Classic end-to-end encrypted`, or `Plaintext`), configure filename encryption and passphrase if migrating to an encrypted mode, and click **Start migration**.
4. The plugin re-uploads all local non-excluded files in the new format and updates the remote root folder metadata (creating `.ogd-keyring.json` automatically for `pqc`).
5. On your other devices, update **Storage mode** (and enter the matching passphrase / filename encryption setting) in plugin settings, click **Reset local sync index**, and run **Sync vault now**.

---

### Multi-Device Installation Guide (4+ Devices)

#### Option A: One-Click Install & Auto-Updates via BRAT (Recommended Before Community Store Listing)

1. On each of your 4 devices (Windows, macOS/Linux, iOS, Android), install **BRAT** (*Obsidian42 - BRAT*) from **Settings → Community plugins → Browse**.
2. Enable **BRAT**, open its settings, and click **Add Beta plugin**.
3. Paste the GitHub repository URL (e.g. `https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync`) and click **Add Plugin**.
4. Enable **Encrypted Drive Sync** under **Settings → Community plugins**.
5. Repeat on your remaining devices—BRAT will automatically pull future GitHub Releases on all devices.

#### Option B: Direct Manual Installation

1. Download `main.js`, `manifest.json`, and `styles.css` from the latest GitHub Release (or build locally with `npm ci` and `npm run build`).
2. On each device, create the folder:
   ```text
   <YourVault>/.obsidian/plugins/encrypted-drive-sync/
   ```
3. Copy `main.js`, `manifest.json`, and `styles.css` into that folder.
4. Restart Obsidian (or click the reload icon in **Community plugins**) and enable **Encrypted Drive Sync**.
5. Configure your Google OAuth Client ID/Secret, set the **same Remote root folder**, **same Storage mode**, and (for E2EE) the **same Passphrase** on all 4 devices.

---

### Commands

- **Sync vault now** (`sync-now`)
- **Toggle automatic sync** (`toggle-auto-sync`)
- **Sign in to Google Drive** (`sign-in-google`)
- **Sign out of Google Drive** (`sign-out-google`)
- **Switch or migrate encryption mode** (`migrate-encryption-mode`)
- **Rotate post-quantum encryption passphrase** (`rotate-pqc-passphrase`)
- **View last sync summary** (`view-sync-summary`)

---

### Network & External Services Disclosure

- **Google OAuth 2.0 (`https://oauth2.googleapis.com`)**: Used solely for authorization URL generation, PKCE / Device Code token exchange, and OAuth refresh token renewal with your own Google Cloud OAuth Client ID.
- **Google Drive API v3 (`https://www.googleapis.com/drive/v3` and `https://www.googleapis.com/upload/drive/v3`)**: Used via Obsidian's `requestUrl` for listing vault files/folders, atomic metadata moves/renames, `256 KiB`-aligned resumable chunked uploads (`HTTP 308`), and byte-range chunked downloads.
- **Desktop Loopback OAuth Redirect (`http://127.0.0.1:<ephemeral-port>/callback`)**: On desktop (`Platform.isDesktop`) when **Desktop browser loopback (PKCE)** is selected, clicking **Sign in** starts a temporary local HTTP listener bound strictly to `127.0.0.1` on an OS-assigned ephemeral port solely to capture Google's OAuth 2.0 redirect code from your local browser, and shuts down immediately after receiving the callback (or timing out). Mobile devices never bind a local port and instead use Google's OAuth Device Code flow or manual PKCE callback paste (`http://127.0.0.1:53682/callback` / `obsidian://encrypted-drive-sync-auth`).
- **Zero Third-Party Servers or Telemetry**: No developer servers, relays, accounts, analytics, or telemetry exist anywhere in this plugin.

---

## 中文说明

**Encrypted Drive Sync**（`v1.0.3`，需 Obsidian `1.14.0+`）是一款跨平台 Obsidian 同步插件，支持将你的笔记与大体积附件（PDF、视频、音频、归档包等）直接同步到你自己的 **Google Drive**（充分利用 2TB / 5TB / 20TB Google One 网盘空间），全面支持 **Windows、macOS、Linux、iOS 和 Android**，支持 **后量子混合端到端加密（`ML-KEM-1024 + X25519 + AES-256-GCM`）**、**经典端到端加密（`AES-256-GCM`）** 与 **明文模式** 自由切换。

### 核心特性

- **全平台兼容（`isDesktopOnly: false`，`minAppVersion: 1.14.0`）**：支持 Windows、macOS、Linux、iOS、Android。全链路使用 Obsidian 原生 `requestUrl`、纯 `DataAdapter` 跨平台分块文件读写、Obsidian 1.14 声明式设置搜索接口（`PluginSettingTab#getSettingDefinitions()`）、标准 WebCrypto API（`window.crypto`）与纯 JS 审计后量子密码库 `@noble`，零顶层 Node/Electron 依赖，零 WASM，零 `fetch()` 调用。
- **3 种存储模式自由切换（后量子混合 ↔ 经典 E2EE ↔ 明文）**：
  - **后量子混合加密（`pqc` / `OGDV2`，默认推荐）**：采用 **ML-KEM-1024（NIST FIPS 203）+ X25519** 每文件独立混合密钥封装，经 **HKDF-SHA-384** 派生文件级 `AES-256-GCM` 分块密钥（严格 `256 KiB` 对齐），抵御“先窃取、未来量子破解”。云端密钥环 `.ogd-keyring.json` 采用抗内存破解的 **Argon2id** 保护，并支持**零上传口令轮换**（改密码只重包 `.ogd-keyring.json`，无需重传任何笔记与大附件）。
  - **经典端到端加密（`e2ee` / `OGDV1`）**：采用 `OGDV1` 分块流式认证加密，本地通过 PBKDF2-HMAC-SHA256（`210,000` 次迭代）+ 每文件独立 HKDF-SHA256 密钥派生，向后完全兼容。
  - **明文模式（`plain`）**：文件原样存储在 Google Drive，可直接在 Google Drive 网页版或手机 App 中预览和检索。
  - **可选文件名加密与一键迁移**：`pqc` 与 `e2ee` 均支持确定性 `.ogd` 文件名加密；通过设置中的 **Migrate remote vault** 可一键在 3 种模式间安全迁移已有云端仓库。
- **专为大文件与 20TB 级网盘设计**：
  - **严格 256 KiB 对齐的上传断点续传与 `.ogdpart` 跨会话下载续传**：支持 `2 MiB / 4 MiB / 8 MiB / 16 MiB` 分块大小（均为 `262,144` 字节的整数倍），上传中断后通过 `HTTP 308` 与 `Content-Range: bytes */total` 自动续传；下载中断后自动保留被同步排除的 `.ogdpart` 分段文件与进度状态，下次同步直接从已完成的块继续下载（若遇到加密校验失败则自动清理重试）。
  - **加密断点续传确定性**：持久化保存断点会话中的 `fileSalt` 与 `ivPrefix`，大文件加密上传中途断网后，下次同步可从断点继续，无需重新上传。
  - **断网异常指数退避重试**：遇到短暂断网、超时或 `HTTP 429/5xx` 限流波动时自动指数退避重试，并在分块上传中自动重新对齐服务端偏移量。
  - **零流量云端与本地重命名/移动追踪**：结合 Obsidian 重命名事件记录与内容哈希匹配（连同 Obsidian 关闭期间在文件管理器里的移动也能识别），重命名或移动数 GB 大附件时直接调用云端元数据移动与本地重命名，**0 字节重复上传/下载**。
  - **纯 `DataAdapter` 跨平台分块流式读写 + 移动端防爆内存保护**：桌面端与移动端统一基于 Obsidian `DataAdapter#appendBinary` 分段追加写入与单活跃文件分片缓存（零 Node `fs` 直接调用）；移动端可配置 **Mobile max file size (MB)**（默认 `150 MB`，设为 `0` 表示不限制），自动跳过超大附件，避免手机闪退。
- **离线 + 同时在线双场景冲突安全同步**：
  - 采用 **本地文件 / 本地同步索引 / Google Drive 云端** 三方比对，并结合 **ETag（`If-Match`）与版本 CAS 前置校验**：即便多台设备**同时在线**修改同一篇笔记触发 `HTTP 412` 并发冲突，也会自动转入冲突保留流程，绝不静默覆盖。
  - 默认冲突策略为 **`keep-both`（保留双版本）**：当多台设备编辑同一篇笔记时，自动将本地版本另存为 `<文件名>.conflict-<设备ID>-<时间戳>.<扩展名>` 并同步到云端，确保所有设备都能看到两个版本，**绝不丢数据**。同时支持 `newer-wins`、`local-wins`、`remote-wins`。
- **生命周期自动同步（启动拉取 + 退出前提交）**：
  - 支持开启 **Sync on startup（启动时自动同步）**，在打开 Obsidian 加载就绪后自动静默拉取最新云端变更（配合 **Remember passphrase** 可在加密模式下免弹窗静默解锁）。
  - 支持开启 **Sync before quit（退出前自动同步）**，桌面端通过 Obsidian 原生 `workspace.on("quit")` 钩子在关闭前冲刷未同步修改（含可配置 `3–120 秒` 退出超时上限，超时自动安全中断并保留断点续传进度，绝不卡死窗口），移动端在切入后台（`visibilitychange`）时尽力冲刷同步。
- **内置安全防线**：
  - 插件自身配置目录 `<configDir>/plugins/encrypted-drive-sync/**`（自动适配自定义 `Vault#configDir`，默认 `.obsidian/plugins/encrypted-drive-sync/**`，包含 OAuth 凭证、密钥、本地记住的口令）、`.git/**`、`.ogd-keyring.json`、`*.ogdtmp` 与 `*.ogdpart` 会被**强制排除**，绝不作为普通笔记同步。
  - 新设备输入错误加密口令时，校验云端 `keyCheck` 失败会立即抛出 `PassphraseMismatchError` 并中止，绝不覆盖或损坏任何文件。

---

### 免费配置 Google Cloud OAuth 凭证指南（无需 CASA 审计）

使用你自己的 Google Cloud 项目并将 OAuth 同意屏幕保持在 **Testing（测试）** 状态，同时将你自己的 Gmail 添加为 **Test user（测试用户）**，即可**完全免费**使用你账号下的全部 Google Drive 空间（含 20TB 计划），无需通过 Google 商业验证或 CASA 安全审计。

#### 第一步：创建项目并启用 Google Drive API

1. 登录 [Google Cloud Console](https://console.cloud.google.com/)，新建一个项目（例如 `Obsidian Drive Sync`）。
2. 进入 **API 和服务 → 库（Library）**。
3. 搜索 **Google Drive API**，点击 **启用（Enable）**。

#### 第二步：配置 OAuth 同意屏幕（关键：保持 Testing 模式 + 添加测试用户）

1. 进入 **API 和服务 → OAuth 同意屏幕**（或新版 **Google Auth Platform → 品牌 / 受众群**）。
2. 用户类型选择 **外部（External）**（若你使用的是 Google Workspace 组织账号，可选 **内部（Internal）**，刷新令牌不会 7 天过期）。
3. 填写应用名称（如 `Obsidian Drive Sync`）和你的联系邮箱并保存。
4. 在 **范围（Scopes / Data Access）** 中添加：
   - `https://www.googleapis.com/auth/drive.file`（**推荐**：仅允许访问本插件创建的文件与目录，且完美支持移动端设备码登录）；或
   - `https://www.googleapis.com/auth/drive`（可选：如需同步网盘中原本已有的文件夹）。
5. **关键步骤**：保持发布状态为 **测试中（Testing）**，**不要**点击“发布应用”。在 **测试用户（Test users）** 中点击 **Add users**，填入你自己的 Google 账号邮箱并保存。
   > **提示**：Google 测试模式下个人账号的 Refresh Token 有效期为 7 天，过期后只需在插件设置里点一下 **Re-authenticate** 几秒即可续期，全程免费且免审计。

#### 第三步：创建 OAuth 2.0 客户端 ID

进入 **API 和服务 → 凭据（Credentials） → 创建凭据 → OAuth 客户端 ID**：

- **桌面端设备（Windows / macOS / Linux）**：
  1. 应用类型选择 **桌面应用（Desktop app）**，创建后复制 **客户端 ID（Client ID）** 与 **客户端密钥（Client secret）**。
  2. 在 Obsidian 插件设置中填入，登录方式选择 **Desktop browser loopback (PKCE)**（一键弹出浏览器完成回调登录）。
- **移动端设备（iOS / Android）— 推荐使用设备码登录（Device Code）**：
  1. 再次点击 **创建凭据 → OAuth 客户端 ID**。
  2. 应用类型选择 **电视和受限输入设备（TVs and Limited Input devices）**，创建后复制 **Client ID** 和 **Client secret**。
  3. 在手机/平板 Obsidian 插件设置中填入该凭据，权限范围选择 **`drive.file`**，登录方式选择 **Device code (recommended for mobile)**。
  4. 点击 **Sign in**，插件会显示 8 位授权码与验证链接，在手机浏览器（或电脑浏览器）打开并输入授权码即可完成授权！

> **备选方案**：如果只想建一个 **桌面应用** 凭据，在手机上可将登录方式选为 **Manual callback URL or code (PKCE)**：浏览器授权后会跳转到 `http://127.0.0.1:...`（页面提示无法连接属正常现象），直接复制地址栏里的完整链接粘贴回 Obsidian 弹窗即可完成登录。

---

### 存储模式对比（后量子混合 vs. 经典 E2EE vs. 明文）与零上传改密

- **后量子混合模式（`pqc` / `OGDV2`，默认）**：`ML-KEM-1024 + X25519 + AES-256-GCM + HKDF-SHA-384 + Argon2id`，兼顾经典与后量子安全，且支持**零上传口令轮换**。
- **经典端到端加密模式（`e2ee` / `OGDV1`）**：`PBKDF2-SHA256 + HKDF-SHA-256 + AES-256-GCM`，兼容旧版 `OGDV1` 仓库。
- **明文模式（`plain`）**：适合希望直接在 Google Drive 网页版/手机端查看、分享或配合其他工具读取 Markdown 和附件的用户。

**后量子模式零上传修改加密口令（Zero-Upload Passphrase Rotation）**：
1. 在插件设置 **Encryption and privacy** 中点击 **Change passphrase**（或执行命令 **Rotate post-quantum encryption passphrase**）。
2. 输入当前口令与新口令确认即可。插件仅重新封装并上传云端 `.ogd-keyring.json`，**0 字节用户文件重传**（即便网盘有数 TB 附件也能秒级完成改密）。
3. 其他设备下次同步时输入新口令即可自动解锁。

**安全切换现有云端仓库的模式**：
1. 先在主力电脑执行一次 **Sync vault now**，确保本地已同步最新内容。
2. 进入插件设置 **Encryption and privacy**，点击 **Migrate remote vault**。
3. 选择目标模式（`Post-quantum hybrid`、`Classic end-to-end encrypted` 或 `Plaintext`），若切换到加密模式则设置口令并确认是否加密文件名，点击 **Start migration**。
4. 插件会自动将全部非排除文件按新格式重新上传并更新云端根目录元数据（切换到 `pqc` 时自动初始化 `.ogd-keyring.json`）。
5. 其他设备随后在设置里改为相同的 **Storage mode**（及口令/文件名加密选项），点击 **Reset local sync index** 后执行 **Sync vault now** 即可。

---

### 4 台设备安装指南

#### 方式一：通过 BRAT 插件一键多端安装与自动更新（推荐）

1. 在 4 台设备的 Obsidian 中，前往 **设置 → 第三方插件 → 社区插件市场**，搜索并安装启用 **BRAT**（*Obsidian42 - BRAT*）。
2. 打开 BRAT 设置，点击 **Add Beta plugin**。
3. 输入你的 GitHub 仓库地址（如 `https://github.com/nascencex-cell/obsidian-gdrive-e2ee-sync`）并添加。
4. 在第三方插件列表中启用 **Encrypted Drive Sync**，今后发布新版本时 BRAT 可一键同步更新全部设备。

#### 方式二：手动复制安装

1. 从 GitHub Releases 下载 `main.js`、`manifest.json` 和 `styles.css`（或在本地运行 `npm ci` 与 `npm run build` 生成）。
2. 在每台设备的仓库目录下新建：
   ```text
   <你的仓库目录>/.obsidian/plugins/encrypted-drive-sync/
   ```
3. 将 `main.js`、`manifest.json`、`styles.css` 三个文件放入该目录。
4. 重启 Obsidian 或刷新第三方插件列表，启用 **Encrypted Drive Sync**。
5. 在 4 台设备上填写你的 Google OAuth 凭据，保持 **Remote root folder（云端根目录名）**、**Storage mode（存储模式）** 以及（E2EE 模式下的）**加密口令** 一致，即可开始跨设备同步。

---

### 网络与外部服务说明

- **Google OAuth 2.0（`https://oauth2.googleapis.com`）**：仅用于使用你自己的 Google Cloud OAuth Client ID 发起授权、PKCE / 设备码令牌交换以及刷新访问令牌。
- **Google Drive API v3（`https://www.googleapis.com/drive/v3` 与 `https://www.googleapis.com/upload/drive/v3`）**：通过 Obsidian `requestUrl` 访问网盘目录树、执行云端元数据移动/重命名、`256 KiB` 对齐的分块断点续传上传（`HTTP 308`）以及分块 `Range` 下载。
- **桌面端本地回环 OAuth 回调（`http://127.0.0.1:<ephemeral-port>/callback`）**：桌面端（`Platform.isDesktop`）选择 **Desktop browser loopback (PKCE)** 点击登录时，仅在登录期间于本地 `127.0.0.1` 随机临时端口启动一次性回环 HTTP 监听以接收浏览器 OAuth 回调码，收到回调或超时后立即关闭；移动端从不监听本地端口，而是采用 Google 设备码模式或手动粘贴 PKCE 回调链接。
- **零第三方服务器与零遥测**：本插件不包含任何第三方中转服务器、账号体系、统计或遥测代码。
