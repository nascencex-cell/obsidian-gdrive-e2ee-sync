import {
	App,
	Notice,
	Platform,
	PluginSettingTab,
	Setting,
	type SettingDefinitionControl,
	type SettingDefinitionGroup,
	type SettingDefinitionItem,
	type SettingDefinitionRender,
} from "obsidian";
import {
	type ConflictStrategy,
	DEFAULT_CHUNK_SIZE,
	DRIVE_CHUNK_ALIGNMENT,
	type DriveScopeMode,
	type EncryptionMode,
	type OAuthMethod,
} from "../types";
import type DriveE2EESyncPlugin from "../main";

const CHUNK_SIZE_OPTIONS: Record<string, string> = {
	[String(2 * 1024 * 1024)]: "2 MiB",
	[String(4 * 1024 * 1024)]: "4 MiB (recommended)",
	[String(8 * 1024 * 1024)]: "8 MiB",
	[String(16 * 1024 * 1024)]: "16 MiB",
};

const VALID_DRIVE_SCOPES: ReadonlySet<DriveScopeMode> = new Set([
	"drive.file",
	"drive",
]);

const VALID_OAUTH_METHODS: ReadonlySet<OAuthMethod> = new Set([
	"pkce-loopback",
	"pkce-manual",
	"device-code",
]);

const VALID_ENCRYPTION_MODES: ReadonlySet<EncryptionMode> = new Set([
	"pqc",
	"e2ee",
	"plain",
]);

const VALID_CONFLICT_STRATEGIES: ReadonlySet<ConflictStrategy> = new Set([
	"keep-both",
	"newer-wins",
	"local-wins",
	"remote-wins",
]);

export class DriveE2EESyncSettingTab extends PluginSettingTab {
	readonly plugin: DriveE2EESyncPlugin;

	constructor(app: App, plugin: DriveE2EESyncPlugin) {
		super(app, plugin);
		this.plugin = plugin;
	}

	private isEncryptedMode(): boolean {
		const mode = this.plugin.settings.encryptionMode;
		return mode === "pqc" || mode === "e2ee";
	}

	override getSettingDefinitions(): SettingDefinitionItem[] {
		return [
			this.buildAccountGroup(),
			this.buildEncryptionGroup(),
			this.buildLargeFilesGroup(),
			this.buildSyncBehaviorGroup(),
		];
	}

	override getControlValue(key: string): unknown {
		switch (key) {
			case "clientId":
				return this.plugin.settings.clientId;
			case "clientSecret":
				return this.plugin.settings.clientSecret;
			case "driveScope":
				return this.plugin.settings.driveScope;
			case "oauthMethod":
				return this.plugin.settings.oauthMethod;
			case "encryptionMode":
				return this.plugin.settings.encryptionMode;
			case "sessionPassphrase":
				return this.plugin.getSessionPassphrase() ?? "";
			case "rememberPassphrase":
				return this.plugin.settings.rememberPassphrase;
			case "encryptFilenames":
				return this.isEncryptedMode() && this.plugin.settings.encryptFilenames;
			case "chunkSizeBytes": {
				const current = String(this.plugin.settings.chunkSizeBytes);
				return Object.prototype.hasOwnProperty.call(CHUNK_SIZE_OPTIONS, current)
					? current
					: String(DEFAULT_CHUNK_SIZE);
			}
			case "maxMobileFileSizeMB":
				return this.plugin.settings.maxMobileFileSizeMB;
			case "remoteRootFolder":
				return this.plugin.settings.remoteRootFolder;
			case "autoSyncEnabled":
				return this.plugin.settings.autoSyncEnabled;
			case "autoSyncIntervalMinutes":
				return this.plugin.settings.autoSyncIntervalMinutes;
			case "syncOnModifyDebounceSeconds":
				return this.plugin.settings.syncOnModifyDebounceSeconds;
			case "syncOnStartup":
				return this.plugin.settings.syncOnStartup;
			case "syncOnQuit":
				return this.plugin.settings.syncOnQuit;
			case "syncOnQuitTimeoutSeconds":
				return this.plugin.settings.syncOnQuitTimeoutSeconds;
			case "conflictStrategy":
				return this.plugin.settings.conflictStrategy;
			case "excludePatterns":
				return this.plugin.settings.excludePatterns.join("\n");
			default:
				return undefined;
		}
	}

	override async setControlValue(key: string, value: unknown): Promise<void> {
		switch (key) {
			case "clientId": {
				this.plugin.settings.clientId =
					typeof value === "string" ? value.trim() : "";
				await this.plugin.saveSettings();
				return;
			}
			case "clientSecret": {
				this.plugin.settings.clientSecret =
					typeof value === "string" ? value.trim() : "";
				await this.plugin.saveSettings();
				return;
			}
			case "driveScope": {
				if (
					typeof value === "string" &&
					VALID_DRIVE_SCOPES.has(value as DriveScopeMode)
				) {
					this.plugin.settings.driveScope = value as DriveScopeMode;
					await this.plugin.saveSettings();
					this.update();
				}
				return;
			}
			case "oauthMethod": {
				if (
					typeof value === "string" &&
					VALID_OAUTH_METHODS.has(value as OAuthMethod)
				) {
					this.plugin.settings.oauthMethod = value as OAuthMethod;
					await this.plugin.saveSettings();
				}
				return;
			}
			case "encryptionMode": {
				if (
					typeof value === "string" &&
					VALID_ENCRYPTION_MODES.has(value as EncryptionMode)
				) {
					this.plugin.settings.encryptionMode = value as EncryptionMode;
					await this.plugin.saveSettings();
					this.refreshDomState();
					this.update();
				}
				return;
			}
			case "sessionPassphrase": {
				const passphrase = typeof value === "string" ? value : "";
				await this.plugin.setSessionPassphrase(passphrase);
				return;
			}
			case "rememberPassphrase": {
				await this.plugin.setRememberPassphrase(Boolean(value));
				return;
			}
			case "encryptFilenames": {
				this.plugin.settings.encryptFilenames = Boolean(value);
				await this.plugin.saveSettings();
				return;
			}
			case "chunkSizeBytes": {
				const parsed = typeof value === "number" ? value : Number(value);
				if (
					Number.isFinite(parsed) &&
					parsed >= DRIVE_CHUNK_ALIGNMENT &&
					parsed % DRIVE_CHUNK_ALIGNMENT === 0
				) {
					this.plugin.settings.chunkSizeBytes = parsed;
					await this.plugin.saveSettings();
				}
				return;
			}
			case "maxMobileFileSizeMB": {
				const parsed =
					typeof value === "number"
						? value
						: Number(typeof value === "string" ? value.trim() : value);
				if (Number.isFinite(parsed) && parsed >= 0) {
					this.plugin.settings.maxMobileFileSizeMB = Math.floor(parsed);
					await this.plugin.saveSettings();
				}
				return;
			}
			case "remoteRootFolder": {
				const raw = typeof value === "string" ? value.trim() : "";
				const trimmed = raw || "ObsidianVault";
				if (trimmed !== this.plugin.settings.remoteRootFolder) {
					this.plugin.settings.remoteRootFolder = trimmed;
					this.plugin.settings.remoteRootFolderId = "";
					await this.plugin.saveSettings();
				}
				return;
			}
			case "autoSyncEnabled": {
				this.plugin.settings.autoSyncEnabled = Boolean(value);
				await this.plugin.saveSettings();
				this.plugin.reconfigureAutoSync();
				this.refreshDomState();
				return;
			}
			case "autoSyncIntervalMinutes": {
				const parsed =
					typeof value === "number"
						? value
						: Number(typeof value === "string" ? value.trim() : value);
				if (Number.isFinite(parsed) && parsed >= 1) {
					this.plugin.settings.autoSyncIntervalMinutes = Math.floor(parsed);
					await this.plugin.saveSettings();
					this.plugin.reconfigureAutoSync();
				}
				return;
			}
			case "syncOnModifyDebounceSeconds": {
				const parsed =
					typeof value === "number"
						? value
						: Number(typeof value === "string" ? value.trim() : value);
				if (Number.isFinite(parsed) && parsed >= 0) {
					this.plugin.settings.syncOnModifyDebounceSeconds = Math.floor(parsed);
					await this.plugin.saveSettings();
				}
				return;
			}
			case "syncOnStartup": {
				this.plugin.settings.syncOnStartup = Boolean(value);
				await this.plugin.saveSettings();
				return;
			}
			case "syncOnQuit": {
				this.plugin.settings.syncOnQuit = Boolean(value);
				await this.plugin.saveSettings();
				this.refreshDomState();
				return;
			}
			case "syncOnQuitTimeoutSeconds": {
				const parsed =
					typeof value === "number"
						? value
						: Number(typeof value === "string" ? value.trim() : value);
				if (Number.isFinite(parsed) && parsed >= 3 && parsed <= 120) {
					this.plugin.settings.syncOnQuitTimeoutSeconds = Math.floor(parsed);
					await this.plugin.saveSettings();
				}
				return;
			}
			case "conflictStrategy": {
				if (
					typeof value === "string" &&
					VALID_CONFLICT_STRATEGIES.has(value as ConflictStrategy)
				) {
					this.plugin.settings.conflictStrategy = value as ConflictStrategy;
					await this.plugin.saveSettings();
				}
				return;
			}
			case "excludePatterns": {
				const lines = Array.isArray(value)
					? value.map((item) => String(item))
					: typeof value === "string"
						? value.split(/\r?\n/)
						: [];
				this.plugin.settings.excludePatterns = lines
					.map((line) => line.trim())
					.filter((line) => line.length > 0);
				await this.plugin.saveSettings();
				return;
			}
			default:
				return;
		}
	}

	private buildAccountGroup(): SettingDefinitionGroup {
		const mobileHint = !Platform.isDesktop || Platform.isMobileApp
			? " On mobile, loopback automatically falls back to manual callback paste."
			: "";
		const isSignedIn = Boolean(this.plugin.settings.tokens?.accessToken);
		const statusDesc = isSignedIn
			? `Connected to Google Drive (scope: ${this.plugin.settings.tokens?.scope || this.plugin.settings.driveScope}).`
			: "Not signed in. Enter your Client ID and secret, then click Sign in.";

		const clientIdControl: SettingDefinitionControl = {
			name: "Client ID",
			desc: "OAuth 2.0 Client ID from your own Google Cloud project (Desktop app for PKCE, or TV and Limited Input devices for device code).",
			control: {
				type: "text",
				key: "clientId",
				placeholder: "1234567890-xxxx.apps.googleusercontent.com",
				defaultValue: "",
			},
		};

		const clientSecretRender: SettingDefinitionRender = {
			id: "clientSecret",
			name: "Client secret",
			desc: "OAuth 2.0 Client Secret paired with your Client ID. Stored only in local plugin settings (never synced).",
			render: (setting: Setting) => {
				setting.addText((text) => {
					text.inputEl.type = "password";
					text.inputEl.autocomplete = "off";
					text
						.setPlaceholder("GOCSPX-...")
						.setValue(this.plugin.settings.clientSecret)
						.onChange((value) => {
							void this.setControlValue("clientSecret", value);
						});
				});
			},
		};

		const driveScopeControl: SettingDefinitionControl = {
			name: "Drive access scope",
			desc: "Use drive.file to restrict access to files created by this plugin, or drive to access existing folders created outside this plugin. Re-sign in after changing.",
			control: {
				type: "dropdown",
				key: "driveScope",
				defaultValue: "drive.file",
				options: {
					"drive.file": "App-created files only (drive.file, recommended)",
					drive: "Full Google Drive access (drive)",
				},
			},
		};

		const oauthMethodControl: SettingDefinitionControl = {
			name: "Sign-in method",
			desc: `Choose how this device completes Google OAuth sign-in.${mobileHint}`,
			control: {
				type: "dropdown",
				key: "oauthMethod",
				defaultValue: "pkce-loopback",
				options: {
					"pkce-loopback": "Desktop browser loopback (PKCE)",
					"pkce-manual": "Manual callback URL or code (PKCE)",
					"device-code": "Device code (recommended for mobile)",
				},
			},
		};

		const connectionStatusRender: SettingDefinitionRender = {
			id: "connectionStatus",
			name: "Connection status",
			desc: statusDesc,
			render: (setting: Setting) => {
				setting.addButton((btn) =>
					btn
						.setButtonText(isSignedIn ? "Re-authenticate" : "Sign in")
						.setCta()
						.onClick(() => {
							void this.handleSignInClick();
						})
				);
				if (isSignedIn) {
					setting.addButton((btn) =>
						btn
							.setButtonText("Sign out")
							.setDestructive()
							.onClick(() => {
								void this.handleSignOutClick();
							})
					);
				}
			},
		};

		return {
			type: "group",
			id: "account",
			heading: "Google Drive account",
			items: [
				clientIdControl,
				clientSecretRender,
				driveScopeControl,
				oauthMethodControl,
				connectionStatusRender,
			],
		};
	}

	private buildEncryptionGroup(): SettingDefinitionGroup {
		const mode = this.plugin.settings.encryptionMode;
		const isEncrypted = this.isEncryptedMode();
		const isPqc = mode === "pqc";

		const passphraseDesc = isPqc
			? "Used with Argon2id to unlock your post-quantum hybrid keyring (ML-KEM-1024 + X25519). Never uploaded to Google Drive."
			: mode === "e2ee"
				? "Used to derive your vault encryption keys locally via PBKDF2-SHA256. Never uploaded to Google Drive."
				: "Only used when storage mode is set to post-quantum hybrid or classic end-to-end encrypted.";

		const encryptionModeControl: SettingDefinitionControl = {
			name: "Storage mode",
			desc: "Choose post-quantum hybrid encryption (OGDV2), classic end-to-end encryption (OGDV1), or plaintext (readable directly in Google Drive). To convert an existing remote vault, use Migrate remote vault below.",
			control: {
				type: "dropdown",
				key: "encryptionMode",
				defaultValue: "pqc",
				options: {
					pqc: "Post-quantum hybrid (ML-KEM-1024 + X25519 + AES-256-GCM)",
					e2ee: "Classic end-to-end encrypted (AES-256-GCM)",
					plain: "Plaintext (readable in Google Drive)",
				},
			},
		};

		const sessionPassphraseRender: SettingDefinitionRender = {
			id: "sessionPassphrase",
			name: "Encryption passphrase",
			desc: passphraseDesc,
			render: (setting: Setting) => {
				setting.addText((text) => {
					text.inputEl.type = "password";
					text.inputEl.autocomplete = "off";
					text.setDisabled(!isEncrypted);
					text
						.setPlaceholder(
							this.plugin.hasActivePassphrase()
								? "Passphrase set for this session"
								: "Enter vault passphrase"
						)
						.setValue(this.plugin.getSessionPassphrase() ?? "")
						.onChange((value) => {
							void this.setControlValue("sessionPassphrase", value);
						});
				});
			},
		};

		const rememberPassphraseControl: SettingDefinitionControl = {
			name: "Remember passphrase on this device",
			desc: "Keep the encryption passphrase in local plugin data so automatic sync can run without prompting on restart.",
			control: {
				type: "toggle",
				key: "rememberPassphrase",
				defaultValue: false,
				disabled: () => !this.isEncryptedMode(),
			},
		};

		const encryptFilenamesControl: SettingDefinitionControl = {
			name: "Encrypt filenames on Google Drive",
			desc: isEncrypted
				? "Deterministically encrypts note and folder names into .ogd identifiers on Google Drive. Changing this for an existing vault requires migrating."
				: "Available only in post-quantum hybrid or classic end-to-end encrypted storage modes.",
			control: {
				type: "toggle",
				key: "encryptFilenames",
				defaultValue: false,
				disabled: () => !this.isEncryptedMode(),
			},
		};

		const rotatePassphraseRender: SettingDefinitionRender = {
			id: "rotatePassphrase",
			name: "Rotate passphrase (zero-upload PQC re-wrap)",
			desc: "Change your post-quantum vault passphrase by re-wrapping only .ogd-keyring.json on Google Drive—zero notes or attachments are re-uploaded.",
			visible: () => this.plugin.settings.encryptionMode === "pqc",
			render: (setting: Setting) => {
				setting.addButton((btn) =>
					btn.setButtonText("Change passphrase").onClick(() => {
						this.plugin.openRotatePassphraseModal();
					})
				);
			},
		};

		const migrateVaultRender: SettingDefinitionRender = {
			id: "migrateVault",
			name: "Migrate remote vault",
			desc: "Re-upload all local files to switch an existing Google Drive vault between post-quantum hybrid, classic end-to-end encrypted, and plaintext modes, or to toggle filename encryption.",
			render: (setting: Setting) => {
				setting.addButton((btn) =>
					btn.setButtonText("Migrate remote vault").onClick(() => {
						this.plugin.openMigrationModal();
					})
				);
			},
		};

		return {
			type: "group",
			id: "encryption",
			heading: "Encryption and privacy",
			items: [
				encryptionModeControl,
				sessionPassphraseRender,
				rememberPassphraseControl,
				encryptFilenamesControl,
				rotatePassphraseRender,
				migrateVaultRender,
			],
		};
	}

	private buildLargeFilesGroup(): SettingDefinitionGroup {
		const chunkSizeControl: SettingDefinitionControl = {
			name: "Chunk size",
			desc: "Resumable upload and download chunk size (aligned to Google Drive 256 KiB boundaries). Larger chunks improve throughput on big attachments.",
			control: {
				type: "dropdown",
				key: "chunkSizeBytes",
				defaultValue: String(DEFAULT_CHUNK_SIZE),
				options: CHUNK_SIZE_OPTIONS,
			},
		};

		const maxMobileFileSizeControl: SettingDefinitionControl = {
			name: "Mobile max file size (MB)",
			desc: "Skip uploading or downloading individual files larger than this limit on iOS and Android to prevent memory pressure. Set 0 for unlimited.",
			control: {
				type: "number",
				key: "maxMobileFileSizeMB",
				placeholder: "150",
				defaultValue: 150,
				min: 0,
				step: 1,
				validate: (val: number) =>
					Number.isFinite(val) && val >= 0
						? undefined
						: "Enter 0 or a positive number.",
			},
		};

		return {
			type: "group",
			id: "large-files",
			heading: "Large files and chunked transfers",
			items: [chunkSizeControl, maxMobileFileSizeControl],
		};
	}

	private buildSyncBehaviorGroup(): SettingDefinitionGroup {
		const configDir = this.app.vault.configDir;

		const remoteRootFolderControl: SettingDefinitionControl = {
			name: "Remote root folder",
			desc: "Folder name inside your Google Drive where this vault is stored. Changing it clears the cached remote folder ID.",
			control: {
				type: "text",
				key: "remoteRootFolder",
				placeholder: "ObsidianVault",
				defaultValue: "ObsidianVault",
			},
		};

		const autoSyncControl: SettingDefinitionControl = {
			name: "Automatic sync",
			desc: "Periodically sync in the background and trigger debounced syncs after local vault edits.",
			control: {
				type: "toggle",
				key: "autoSyncEnabled",
				defaultValue: false,
			},
		};

		const autoSyncIntervalControl: SettingDefinitionControl = {
			name: "Auto-sync interval (minutes)",
			desc: "Minutes between scheduled background sync runs when automatic sync is enabled.",
			control: {
				type: "number",
				key: "autoSyncIntervalMinutes",
				placeholder: "15",
				defaultValue: 15,
				min: 1,
				step: 1,
				validate: (val: number) =>
					Number.isFinite(val) && val >= 1
						? undefined
						: "Interval must be at least 1 minute.",
			},
		};

		const modifyDebounceControl: SettingDefinitionControl = {
			name: "Modify debounce (seconds)",
			desc: "Seconds to wait after the last local edit before running an automatic sync. Set 0 to disable edit-triggered sync.",
			control: {
				type: "number",
				key: "syncOnModifyDebounceSeconds",
				placeholder: "30",
				defaultValue: 30,
				min: 0,
				step: 1,
				validate: (val: number) =>
					Number.isFinite(val) && val >= 0
						? undefined
						: "Enter 0 or a positive number.",
			},
		};

		const syncOnStartupControl: SettingDefinitionControl = {
			name: "Sync on startup",
			desc: "Automatically run a silent sync when Obsidian finishes loading. In encrypted modes, enable Remember passphrase on this device so startup sync can unlock automatically.",
			control: {
				type: "toggle",
				key: "syncOnStartup",
				defaultValue: false,
			},
		};

		const syncOnQuitControl: SettingDefinitionControl = {
			name: "Sync before quit",
			desc: "Automatically flush unsynced changes when closing Obsidian on desktop (or when moving Obsidian to the background on mobile). Requires an unlocked or remembered passphrase in encrypted modes.",
			control: {
				type: "toggle",
				key: "syncOnQuit",
				defaultValue: false,
			},
		};

		const syncOnQuitTimeoutControl: SettingDefinitionControl = {
			name: "Quit sync timeout (seconds)",
			desc: "Maximum seconds to wait for pre-quit sync before letting Obsidian close cleanly (resumable chunk progress is saved for the next launch).",
			control: {
				type: "number",
				key: "syncOnQuitTimeoutSeconds",
				placeholder: "15",
				defaultValue: 15,
				min: 3,
				max: 120,
				step: 1,
				disabled: () => !this.plugin.settings.syncOnQuit,
				validate: (val: number) =>
					Number.isFinite(val) && val >= 3 && val <= 120
						? undefined
						: "Timeout must be between 3 and 120 seconds.",
			},
		};

		const conflictStrategyControl: SettingDefinitionControl = {
			name: "Conflict resolution",
			desc: "How to handle files modified independently on multiple offline devices.",
			control: {
				type: "dropdown",
				key: "conflictStrategy",
				defaultValue: "keep-both",
				options: {
					"keep-both": "Keep both versions (recommended)",
					"newer-wins": "Newer modification time wins",
					"local-wins": "Local device wins",
					"remote-wins": "Google Drive wins",
				},
			},
		};

		const excludePatternsControl: SettingDefinitionControl = {
			name: "Excluded path patterns",
			desc: "One glob pattern per line (*, **, ?). This plugin's own credentials folder and .git/** are always excluded automatically.",
			control: {
				type: "textarea",
				key: "excludePatterns",
				rows: 5,
				placeholder: `${configDir}/workspace*.json\n.trash/**\n.DS_Store`,
				defaultValue: "",
			},
		};

		const manualSyncRender: SettingDefinitionRender = {
			id: "manualSyncMaintenance",
			name: "Manual sync and maintenance",
			desc: `Device ID: ${this.plugin.settings.deviceId}. Run a manual sync immediately or reset the local sync index without deleting files.`,
			render: (setting: Setting) => {
				setting
					.addButton((btn) =>
						btn
							.setButtonText("Sync now")
							.setCta()
							.onClick(() => {
								void this.plugin.syncNow();
							})
					)
					.addButton((btn) =>
						btn
							.setButtonText("Reset local sync index")
							.setDestructive()
							.onClick(() => {
								void this.handleResetSyncIndexClick();
							})
					);
			},
		};

		return {
			type: "group",
			id: "sync-behavior",
			heading: "Sync behavior",
			items: [
				remoteRootFolderControl,
				autoSyncControl,
				autoSyncIntervalControl,
				modifyDebounceControl,
				syncOnStartupControl,
				syncOnQuitControl,
				syncOnQuitTimeoutControl,
				conflictStrategyControl,
				excludePatternsControl,
				manualSyncRender,
			],
		};
	}

	private async handleSignInClick(): Promise<void> {
		await this.plugin.startAuthFlow();
		this.update();
	}

	private async handleSignOutClick(): Promise<void> {
		await this.plugin.signOut();
		this.update();
	}

	private async handleResetSyncIndexClick(): Promise<void> {
		await this.plugin.resetSyncIndex();
		new Notice(
			"Local sync index cleared. The next sync will perform a fresh reconciliation without deleting files."
		);
	}
}
