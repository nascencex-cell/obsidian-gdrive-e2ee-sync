import { App, Notice, Platform, PluginSettingTab, Setting } from "obsidian";
import {
	ConflictStrategy,
	DRIVE_CHUNK_ALIGNMENT,
	DriveScopeMode,
	EncryptionMode,
	OAuthMethod,
} from "../types";
import type DriveE2EESyncPlugin from "../main";

const CHUNK_SIZE_OPTIONS: ReadonlyArray<{ bytes: number; label: string }> = [
	{ bytes: 2 * 1024 * 1024, label: "2 MiB" },
	{ bytes: 4 * 1024 * 1024, label: "4 MiB (recommended)" },
	{ bytes: 8 * 1024 * 1024, label: "8 MiB" },
	{ bytes: 16 * 1024 * 1024, label: "16 MiB" },
];

export class DriveE2EESyncSettingTab extends PluginSettingTab {
	private readonly plugin: DriveE2EESyncPlugin;

	constructor(app: App, plugin: DriveE2EESyncPlugin) {
		super(app, plugin);
		this.plugin = plugin;
	}

	display(): void {
		const { containerEl } = this;
		containerEl.empty();

		this.renderAccountSection(containerEl);
		this.renderEncryptionSection(containerEl);
		this.renderLargeFilesSection(containerEl);
		this.renderSyncBehaviorSection(containerEl);
	}

	private renderAccountSection(containerEl: HTMLElement): void {
		new Setting(containerEl).setName("Google Drive account").setHeading();

		new Setting(containerEl)
			.setName("Client ID")
			.setDesc(
				"OAuth 2.0 Client ID from your own Google Cloud project (Desktop app for PKCE, or TV and Limited Input devices for device code)."
			)
			.addText((text) => {
				text.setPlaceholder("1234567890-xxxx.apps.googleusercontent.com")
					.setValue(this.plugin.settings.clientId)
					.onChange(async (value) => {
						this.plugin.settings.clientId = value.trim();
						await this.plugin.saveSettings();
					});
				text.inputEl.autocomplete = "off";
			});

		new Setting(containerEl)
			.setName("Client secret")
			.setDesc(
				"OAuth 2.0 Client Secret paired with your Client ID. Stored only in local plugin settings (never synced)."
			)
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder("GOCSPX-...")
					.setValue(this.plugin.settings.clientSecret)
					.onChange(async (value) => {
						this.plugin.settings.clientSecret = value.trim();
						await this.plugin.saveSettings();
					});
			});

		new Setting(containerEl)
			.setName("Drive access scope")
			.setDesc(
				"Use drive.file to restrict access to files created by this plugin, or drive to access existing folders created outside this plugin. Re-sign in after changing."
			)
			.addDropdown((dd) =>
				dd
					.addOption("drive.file", "App-created files only (drive.file, recommended)")
					.addOption("drive", "Full Google Drive access (drive)")
					.setValue(this.plugin.settings.driveScope)
					.onChange(async (value) => {
						this.plugin.settings.driveScope = value as DriveScopeMode;
						await this.plugin.saveSettings();
					})
			);

		const mobileHint = Platform.isMobileApp
			? " On mobile, loopback automatically falls back to manual callback paste."
			: "";

		new Setting(containerEl)
			.setName("Sign-in method")
			.setDesc(
				`Choose how this device completes Google OAuth sign-in.${mobileHint}`
			)
			.addDropdown((dd) =>
				dd
					.addOption("pkce-loopback", "Desktop browser loopback (PKCE)")
					.addOption("pkce-manual", "Manual callback URL or code (PKCE)")
					.addOption("device-code", "Device code (recommended for mobile)")
					.setValue(this.plugin.settings.oauthMethod)
					.onChange(async (value) => {
						this.plugin.settings.oauthMethod = value as OAuthMethod;
						await this.plugin.saveSettings();
					})
			);

		const isSignedIn = Boolean(this.plugin.settings.tokens?.accessToken);
		const statusDesc = isSignedIn
			? `Connected to Google Drive (scope: ${this.plugin.settings.tokens?.scope || this.plugin.settings.driveScope}).`
			: "Not signed in. Enter your Client ID and secret, then click Sign in.";

		const connectionSetting = new Setting(containerEl)
			.setName("Connection status")
			.setDesc(statusDesc)
			.addButton((btn) =>
				btn
					.setButtonText(isSignedIn ? "Re-authenticate" : "Sign in")
					.setCta()
					.onClick(async () => {
						await this.plugin.startAuthFlow();
						this.display();
					})
			);

		if (isSignedIn) {
			connectionSetting.addButton((btn) =>
				btn
					.setButtonText("Sign out")
					.setWarning()
					.onClick(async () => {
						await this.plugin.signOut();
						this.display();
					})
			);
		}
	}

	private renderEncryptionSection(containerEl: HTMLElement): void {
		new Setting(containerEl).setName("Encryption and privacy").setHeading();

		const mode = this.plugin.settings.encryptionMode;
		const isEncrypted = mode === "pqc" || mode === "e2ee";
		const isPqc = mode === "pqc";

		new Setting(containerEl)
			.setName("Storage mode")
			.setDesc(
				"Choose post-quantum hybrid encryption (OGDV2), classic end-to-end encryption (OGDV1), or plaintext (readable directly in Google Drive). To convert an existing remote vault, use Migrate remote vault below."
			)
			.addDropdown((dd) =>
				dd
					.addOption(
						"pqc",
						"Post-quantum hybrid (ML-KEM-1024 + X25519 + AES-256-GCM)"
					)
					.addOption("e2ee", "Classic end-to-end encrypted (AES-256-GCM)")
					.addOption("plain", "Plaintext (readable in Google Drive)")
					.setValue(mode)
					.onChange(async (value) => {
						this.plugin.settings.encryptionMode = value as EncryptionMode;
						await this.plugin.saveSettings();
						this.display();
					})
			);

		const passphraseDesc = isPqc
			? "Used with Argon2id to unlock your post-quantum hybrid keyring (ML-KEM-1024 + X25519). Never uploaded to Google Drive."
			: mode === "e2ee"
				? "Used to derive your vault encryption keys locally via PBKDF2-SHA256. Never uploaded to Google Drive."
				: "Only used when storage mode is set to post-quantum hybrid or classic end-to-end encrypted.";

		new Setting(containerEl)
			.setName("Encryption passphrase")
			.setDesc(passphraseDesc)
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setDisabled(!isEncrypted);
				text.setPlaceholder(
					this.plugin.hasActivePassphrase()
						? "Passphrase set for this session"
						: "Enter vault passphrase"
				)
					.setValue(this.plugin.getSessionPassphrase() ?? "")
					.onChange(async (value) => {
						await this.plugin.setSessionPassphrase(value);
					});
			});

		new Setting(containerEl)
			.setName("Remember passphrase on this device")
			.setDesc(
				"Keep the encryption passphrase in local plugin data so automatic sync can run without prompting on restart."
			)
			.addToggle((toggle) =>
				toggle
					.setDisabled(!isEncrypted)
					.setValue(this.plugin.settings.rememberPassphrase)
					.onChange(async (value) => {
						await this.plugin.setRememberPassphrase(value);
					})
			);

		new Setting(containerEl)
			.setName("Encrypt filenames on Google Drive")
			.setDesc(
				isEncrypted
					? "Deterministically encrypts note and folder names into .ogd identifiers on Google Drive. Changing this for an existing vault requires migrating."
					: "Available only in post-quantum hybrid or classic end-to-end encrypted storage modes."
			)
			.addToggle((toggle) =>
				toggle
					.setDisabled(!isEncrypted)
					.setValue(isEncrypted && this.plugin.settings.encryptFilenames)
					.onChange(async (value) => {
						this.plugin.settings.encryptFilenames = value;
						await this.plugin.saveSettings();
					})
			);

		if (isPqc) {
			new Setting(containerEl)
				.setName("Rotate passphrase (zero-upload PQC re-wrap)")
				.setDesc(
					"Change your post-quantum vault passphrase by re-wrapping only .ogd-keyring.json on Google Drive—zero notes or attachments are re-uploaded."
				)
				.addButton((btn) =>
					btn.setButtonText("Change passphrase").onClick(() => {
						this.plugin.openRotatePassphraseModal();
					})
				);
		}

		new Setting(containerEl)
			.setName("Migrate remote vault")
			.setDesc(
				"Re-upload all local files to switch an existing Google Drive vault between post-quantum hybrid, classic end-to-end encrypted, and plaintext modes, or to toggle filename encryption."
			)
			.addButton((btn) =>
				btn.setButtonText("Migrate remote vault").onClick(() => {
					this.plugin.openMigrationModal();
				})
			);
	}

	private renderLargeFilesSection(containerEl: HTMLElement): void {
		new Setting(containerEl).setName("Large files and chunked transfers").setHeading();

		const currentChunkStr = String(this.plugin.settings.chunkSizeBytes);

		new Setting(containerEl)
			.setName("Chunk size")
			.setDesc(
				"Resumable upload and download chunk size (aligned to Google Drive 256 KiB boundaries). Larger chunks improve throughput on big attachments."
			)
			.addDropdown((dd) => {
				for (const option of CHUNK_SIZE_OPTIONS) {
					dd.addOption(String(option.bytes), option.label);
				}
				const knownValues = CHUNK_SIZE_OPTIONS.map((o) => String(o.bytes));
				dd.setValue(
					knownValues.includes(currentChunkStr)
						? currentChunkStr
						: String(4 * 1024 * 1024)
				);
				dd.onChange(async (value) => {
					const parsed = Number(value);
					if (
						Number.isFinite(parsed) &&
						parsed >= DRIVE_CHUNK_ALIGNMENT &&
						parsed % DRIVE_CHUNK_ALIGNMENT === 0
					) {
						this.plugin.settings.chunkSizeBytes = parsed;
						await this.plugin.saveSettings();
					}
				});
			});

		new Setting(containerEl)
			.setName("Mobile max file size (MB)")
			.setDesc(
				"Skip uploading or downloading individual files larger than this limit on iOS and Android to prevent memory pressure. Set 0 for unlimited."
			)
			.addText((text) =>
				text
					.setPlaceholder("150")
					.setValue(String(this.plugin.settings.maxMobileFileSizeMB))
					.onChange(async (value) => {
						const parsed = Number(value.trim());
						if (Number.isFinite(parsed) && parsed >= 0) {
							this.plugin.settings.maxMobileFileSizeMB = Math.floor(parsed);
							await this.plugin.saveSettings();
						}
					})
			);
	}

	private renderSyncBehaviorSection(containerEl: HTMLElement): void {
		new Setting(containerEl).setName("Sync behavior").setHeading();

		new Setting(containerEl)
			.setName("Remote root folder")
			.setDesc(
				"Folder name inside your Google Drive where this vault is stored. Changing it clears the cached remote folder ID."
			)
			.addText((text) =>
				text
					.setPlaceholder("ObsidianVault")
					.setValue(this.plugin.settings.remoteRootFolder)
					.onChange(async (value) => {
						const trimmed = value.trim() || "ObsidianVault";
						if (trimmed !== this.plugin.settings.remoteRootFolder) {
							this.plugin.settings.remoteRootFolder = trimmed;
							this.plugin.settings.remoteRootFolderId = "";
							await this.plugin.saveSettings();
						}
					})
			);

		new Setting(containerEl)
			.setName("Automatic sync")
			.setDesc(
				"Periodically sync in the background and trigger debounced syncs after local vault edits."
			)
			.addToggle((toggle) =>
				toggle
					.setValue(this.plugin.settings.autoSyncEnabled)
					.onChange(async (value) => {
						this.plugin.settings.autoSyncEnabled = value;
						await this.plugin.saveSettings();
						this.plugin.reconfigureAutoSync();
					})
			);

		new Setting(containerEl)
			.setName("Auto-sync interval (minutes)")
			.setDesc("Minutes between scheduled background sync runs when automatic sync is enabled.")
			.addText((text) =>
				text
					.setPlaceholder("15")
					.setValue(String(this.plugin.settings.autoSyncIntervalMinutes))
					.onChange(async (value) => {
						const parsed = Number(value.trim());
						if (Number.isFinite(parsed) && parsed >= 1) {
							this.plugin.settings.autoSyncIntervalMinutes = Math.floor(parsed);
							await this.plugin.saveSettings();
							this.plugin.reconfigureAutoSync();
						}
					})
			);

		new Setting(containerEl)
			.setName("Modify debounce (seconds)")
			.setDesc(
				"Seconds to wait after the last local edit before running an automatic sync. Set 0 to disable edit-triggered sync."
			)
			.addText((text) =>
				text
					.setPlaceholder("30")
					.setValue(String(this.plugin.settings.syncOnModifyDebounceSeconds))
					.onChange(async (value) => {
						const parsed = Number(value.trim());
						if (Number.isFinite(parsed) && parsed >= 0) {
							this.plugin.settings.syncOnModifyDebounceSeconds = Math.floor(parsed);
							await this.plugin.saveSettings();
						}
					})
			);

		new Setting(containerEl)
			.setName("Conflict resolution")
			.setDesc(
				"How to handle files modified independently on multiple offline devices."
			)
			.addDropdown((dd) =>
				dd
					.addOption("keep-both", "Keep both versions (recommended)")
					.addOption("newer-wins", "Newer modification time wins")
					.addOption("local-wins", "Local device wins")
					.addOption("remote-wins", "Google Drive wins")
					.setValue(this.plugin.settings.conflictStrategy)
					.onChange(async (value) => {
						this.plugin.settings.conflictStrategy = value as ConflictStrategy;
						await this.plugin.saveSettings();
					})
			);

		new Setting(containerEl)
			.setName("Excluded path patterns")
			.setDesc(
				"One glob pattern per line (*, **, ?). This plugin's own credentials folder and .git/** are always excluded automatically."
			)
			.addTextArea((area) => {
				area.inputEl.rows = 5;
				area.inputEl.addClass("gdrive-e2ee-textarea");
				area.setPlaceholder(".obsidian/workspace*.json\n.trash/**\n.DS_Store")
					.setValue(this.plugin.settings.excludePatterns.join("\n"))
					.onChange(async (value) => {
						this.plugin.settings.excludePatterns = value
							.split(/\r?\n/)
							.map((line) => line.trim())
							.filter((line) => line.length > 0);
						await this.plugin.saveSettings();
					});
			});

		new Setting(containerEl)
			.setName("Manual sync and maintenance")
			.setDesc(
				`Device ID: ${this.plugin.settings.deviceId}. Run a manual sync immediately or reset the local sync index without deleting files.`
			)
			.addButton((btn) =>
				btn
					.setButtonText("Sync now")
					.setCta()
					.onClick(async () => {
						await this.plugin.syncNow();
					})
			)
			.addButton((btn) =>
				btn
					.setButtonText("Reset local sync index")
					.setWarning()
					.onClick(async () => {
						await this.plugin.resetSyncIndex();
						new Notice(
							"Local sync index cleared. The next sync will perform a fresh reconciliation without deleting files."
						);
					})
			);
	}
}
