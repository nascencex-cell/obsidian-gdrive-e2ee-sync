import {
	Notice,
	ObsidianProtocolData,
	Platform,
	Plugin,
	TFolder,
	Tasks,
	setIcon,
} from "obsidian";
import {
	DEFAULT_CHUNK_SIZE,
	DEFAULT_SETTINGS,
	DRIVE_CHUNK_ALIGNMENT,
	EncryptionMode,
	OAuthMethod,
	OAuthTokens,
	PLUGIN_ID,
	PersistedSyncState,
	PluginSettings,
	SyncProgressEvent,
	SyncRunSummary,
	buildDefaultExcludePatterns,
} from "./types";
import { ObsidianChunkFileAdapter } from "./storage/fileChunkIO";
import { ObsidianHttpClient } from "./gdrive/httpClient";
import {
	TokenManager,
	buildPkceAuthRequest,
	exchangeAuthCodeForTokens,
	parseAuthCallbackInput,
	pollDeviceCodeTokens,
	runDesktopLoopbackAuth,
	startDeviceCodeAuth,
} from "./gdrive/oauth";
import { GoogleDriveClient } from "./gdrive/driveClient";
import { SyncStateStore, createEmptySyncState } from "./sync/syncIndex";
import { PassphraseMismatchError, SyncEngine } from "./sync/syncEngine";
import { isPathExcluded } from "./utils/pathFilter";
import { DriveE2EESyncSettingTab } from "./ui/settingsTab";
import {
	ConfirmModeMigrationModal,
	DeviceCodeAuthModal,
	ManualAuthCodeModal,
	PassphrasePromptModal,
	PassphrasePromptResult,
	RotatePassphraseModal,
	SyncSummaryModal,
} from "./ui/modals";

interface PersistedPluginData {
	settings: PluginSettings;
	syncState: PersistedSyncState;
}

interface PendingPkceState {
	codeVerifier: string;
	state: string;
	redirectUri: string;
	modal?: ManualAuthCodeModal;
	resolve: (ok: boolean) => void;
}

const MANUAL_PKCE_REDIRECT_URI = "http://127.0.0.1:53682/callback";
const PROTOCOL_AUTH_ACTION = "encrypted-drive-sync-auth";

function generateDeviceId(): string {
	const bytes = new Uint8Array(4);
	window.crypto.getRandomValues(bytes);
	let hex = "";
	for (const b of bytes) {
		hex += b.toString(16).padStart(2, "0");
	}
	return `dev-${hex}`;
}

function formatMegabytes(bytes: number): string {
	return (bytes / (1024 * 1024)).toFixed(1);
}

function formatTimeHHMM(timestampMs: number): string {
	const d = new Date(timestampMs);
	const hh = String(d.getHours()).padStart(2, "0");
	const mm = String(d.getMinutes()).padStart(2, "0");
	return `${hh}:${mm}`;
}

function extractErrorMessage(err: unknown): string {
	if (err instanceof Error && err.message) {
		return err.message;
	}
	return String(err);
}

function isEncryptedMode(mode: EncryptionMode): boolean {
	return mode === "pqc" || mode === "e2ee";
}

function describeModeShort(mode: EncryptionMode): string {
	switch (mode) {
		case "pqc":
			return "post-quantum hybrid";
		case "e2ee":
			return "classic end-to-end encrypted";
		case "plain":
			return "plaintext";
	}
}

export default class DriveE2EESyncPlugin extends Plugin {
	settings: PluginSettings = {
		...DEFAULT_SETTINGS,
		excludePatterns: [...DEFAULT_SETTINGS.excludePatterns],
	};

	private stateStore: SyncStateStore = new SyncStateStore(createEmptySyncState());
	private httpClient!: ObsidianHttpClient;
	private tokenManager!: TokenManager;
	private driveClient!: GoogleDriveClient;
	private fileAdapter!: ObsidianChunkFileAdapter;
	private engine!: SyncEngine;

	private sessionPassphrase: string | null = null;
	private lastSummary: SyncRunSummary | null = null;

	private ribbonIconEl: HTMLElement | null = null;
	private statusBarEl: HTMLElement | null = null;
	private settingTab: DriveE2EESyncSettingTab | null = null;
	private autoSyncIntervalId: number | null = null;
	private modifyDebounceTimer: number | null = null;
	private vaultReady = false;

	private activeSyncAbortController: AbortController | null = null;
	private activeSyncPromise: Promise<SyncRunSummary | null> | null = null;
	private activeAuthAbortController: AbortController | null = null;
	private pendingPkceAuth: PendingPkceState | null = null;
	private saveQueue: Promise<void> = Promise.resolve();
	private isQuitting = false;
	private lastBackgroundSyncAt = 0;

	async onload(): Promise<void> {
		await this.loadPluginData();

		this.httpClient = new ObsidianHttpClient();
		this.tokenManager = new TokenManager(this.httpClient, {
			getCredentials: () => ({
				clientId: this.settings.clientId.trim(),
				clientSecret: this.settings.clientSecret.trim(),
				tokens: this.settings.tokens,
			}),
			onTokensUpdated: async (tokens: OAuthTokens) => {
				this.settings.tokens = tokens;
				await this.savePluginData();
			},
		});
		this.driveClient = new GoogleDriveClient(this.httpClient, () =>
			this.tokenManager.getValidAccessToken()
		);
		this.fileAdapter = new ObsidianChunkFileAdapter(this.app, PLUGIN_ID);
		this.engine = new SyncEngine({
			adapter: this.fileAdapter,
			drive: this.driveClient,
			stateStore: this.stateStore,
			saveState: () => this.savePluginData(),
			getSettings: () => this.settings,
			updateSettings: async (patch: Partial<PluginSettings>) => {
				this.settings = { ...this.settings, ...patch };
				await this.savePluginData();
			},
			getPassphrase: () => this.sessionPassphrase,
			getConfigDir: () => this.app.vault.configDir,
			onProgress: (ev: SyncProgressEvent) => {
				this.handleSyncProgress(ev);
			},
		});

		this.ribbonIconEl = this.addRibbonIcon(
			"cloud",
			"Sync vault with Google Drive",
			() => {
				void this.syncNow();
			}
		);

		this.statusBarEl = this.addStatusBarItem();
		this.statusBarEl.addClass("gdrive-e2ee-status-bar");
		this.statusBarEl.addEventListener("click", () => {
			if (this.lastSummary) {
				new SyncSummaryModal(this.app, this.lastSummary).open();
			} else {
				void this.syncNow();
			}
		});
		const lastSyncAt = this.stateStore.getLastSyncAt();
		if (lastSyncAt) {
			this.setStatusBar(`Drive sync: synced ${formatTimeHHMM(lastSyncAt)}`);
		} else {
			this.setStatusBar("Drive sync: idle");
		}

		this.settingTab = new DriveE2EESyncSettingTab(this.app, this);
		this.addSettingTab(this.settingTab);

		this.registerCommands();

		this.registerObsidianProtocolHandler(PROTOCOL_AUTH_ACTION, (params) => {
			void this.handleProtocolAuthCallback(params);
		});

		this.app.workspace.onLayoutReady(() => {
			this.vaultReady = true;
			if (this.settings.syncOnStartup) {
				void this.runStartupSync();
			}
		});

		this.registerEvent(
			this.app.vault.on("create", (file) => {
				this.scheduleDebouncedSync(file.path);
			})
		);
		this.registerEvent(
			this.app.vault.on("modify", (file) => {
				this.scheduleDebouncedSync(file.path);
			})
		);
		this.registerEvent(
			this.app.vault.on("delete", (file) => {
				this.scheduleDebouncedSync(file.path);
			})
		);
		this.registerEvent(
			this.app.vault.on("rename", (file, oldPath) => {
				if (
					!(file instanceof TFolder) &&
					!this.engine.isSyncing() &&
					oldPath &&
					file.path &&
					!isPathExcluded(
						oldPath,
						this.settings.excludePatterns,
						this.app.vault.configDir
					) &&
					!isPathExcluded(
						file.path,
						this.settings.excludePatterns,
						this.app.vault.configDir
					)
				) {
					this.stateStore.recordLocalRename(oldPath, file.path);
					void this.savePluginData();
				}
				this.scheduleDebouncedSync(file.path);
				this.scheduleDebouncedSync(oldPath);
			})
		);

		this.registerEvent(
			this.app.workspace.on("quit", (tasks: Tasks) => {
				this.handleWorkspaceQuit(tasks);
			})
		);

		this.registerDomEvent(activeDocument, "visibilitychange", () => {
			if (activeDocument.visibilityState === "hidden") {
				this.handleVisibilityHidden();
			}
		});

		this.reconfigureAutoSync();
	}

	onunload(): void {
		if (this.autoSyncIntervalId !== null) {
			window.clearInterval(this.autoSyncIntervalId);
			this.autoSyncIntervalId = null;
		}
		if (this.modifyDebounceTimer !== null) {
			window.clearTimeout(this.modifyDebounceTimer);
			this.modifyDebounceTimer = null;
		}
		if (this.activeSyncAbortController) {
			this.activeSyncAbortController.abort();
			this.activeSyncAbortController = null;
		}
		if (this.activeAuthAbortController) {
			this.activeAuthAbortController.abort();
			this.activeAuthAbortController = null;
		}
		this.clearPendingPkce(false);
		this.settingTab = null;
		this.sessionPassphrase = null;
	}

	private registerCommands(): void {
		this.addCommand({
			id: "sync-now",
			name: "Sync vault now",
			callback: () => {
				void this.syncNow();
			},
		});

		this.addCommand({
			id: "toggle-auto-sync",
			name: "Toggle automatic sync",
			callback: () => {
				void this.toggleAutoSync();
			},
		});

		this.addCommand({
			id: "sign-in-google",
			name: "Sign in to Google Drive",
			callback: () => {
				void this.startAuthFlow();
			},
		});

		this.addCommand({
			id: "sign-out-google",
			name: "Sign out of Google Drive",
			callback: () => {
				void this.signOut();
			},
		});

		this.addCommand({
			id: "migrate-encryption-mode",
			name: "Switch or migrate encryption mode",
			callback: () => {
				this.openMigrationModal();
			},
		});

		this.addCommand({
			id: "rotate-pqc-passphrase",
			name: "Rotate post-quantum encryption passphrase",
			callback: () => {
				this.openRotatePassphraseModal();
			},
		});

		this.addCommand({
			id: "view-sync-summary",
			name: "View last sync summary",
			callback: () => {
				if (this.lastSummary) {
					new SyncSummaryModal(this.app, this.lastSummary).open();
				} else {
					new Notice("No sync summary is available yet in this session.");
				}
			},
		});
	}

	private async toggleAutoSync(): Promise<void> {
		this.settings.autoSyncEnabled = !this.settings.autoSyncEnabled;
		await this.saveSettings();
		this.reconfigureAutoSync();
		this.settingTab?.update();
		new Notice(
			this.settings.autoSyncEnabled
				? "Automatic Google Drive sync enabled."
				: "Automatic Google Drive sync disabled."
		);
	}

	private async loadPluginData(): Promise<void> {
		const raw = (await this.loadData()) as Partial<PersistedPluginData> | null;
		const loadedSettings: Partial<PluginSettings> =
			raw && typeof raw === "object" && raw.settings && typeof raw.settings === "object"
				? raw.settings
				: {};

		this.settings = {
			...DEFAULT_SETTINGS,
			...loadedSettings,
			excludePatterns: Array.isArray(loadedSettings.excludePatterns)
				? [...loadedSettings.excludePatterns]
				: buildDefaultExcludePatterns(this.app.vault.configDir),
		};

		if (
			!Number.isFinite(this.settings.chunkSizeBytes) ||
			this.settings.chunkSizeBytes < DRIVE_CHUNK_ALIGNMENT ||
			this.settings.chunkSizeBytes % DRIVE_CHUNK_ALIGNMENT !== 0
		) {
			this.settings.chunkSizeBytes = DEFAULT_CHUNK_SIZE;
		}

		this.settings.syncOnStartup = Boolean(this.settings.syncOnStartup);
		this.settings.syncOnQuit = Boolean(this.settings.syncOnQuit);
		if (
			!Number.isFinite(this.settings.syncOnQuitTimeoutSeconds) ||
			this.settings.syncOnQuitTimeoutSeconds < 3 ||
			this.settings.syncOnQuitTimeoutSeconds > 120
		) {
			this.settings.syncOnQuitTimeoutSeconds = 15;
		} else {
			this.settings.syncOnQuitTimeoutSeconds = Math.floor(
				this.settings.syncOnQuitTimeoutSeconds
			);
		}

		let needsSave = false;
		if (!this.settings.deviceId) {
			this.settings.deviceId = generateDeviceId();
			needsSave = true;
		}

		this.stateStore = SyncStateStore.fromJSON(
			raw && typeof raw === "object" ? raw.syncState : createEmptySyncState()
		);

		this.sessionPassphrase =
			this.settings.rememberPassphrase && this.settings.savedPassphrase
				? this.settings.savedPassphrase
				: null;

		if (needsSave) {
			await this.savePluginData();
		}
	}

	async saveSettings(): Promise<void> {
		await this.savePluginData();
	}

	private savePluginData(): Promise<void> {
		const snapshot: PersistedPluginData = {
			settings: {
				...this.settings,
				excludePatterns: [...this.settings.excludePatterns],
			},
			syncState: this.stateStore.toJSON(),
		};
		this.saveQueue = this.saveQueue
			.catch(() => undefined)
			.then(() => this.saveData(snapshot));
		return this.saveQueue;
	}

	hasActivePassphrase(): boolean {
		return Boolean(this.sessionPassphrase);
	}

	getSessionPassphrase(): string | null {
		return this.sessionPassphrase;
	}

	async setSessionPassphrase(passphrase: string): Promise<void> {
		this.sessionPassphrase = passphrase || null;
		if (this.settings.rememberPassphrase) {
			this.settings.savedPassphrase = passphrase;
			await this.savePluginData();
		}
	}

	async setRememberPassphrase(remember: boolean): Promise<void> {
		this.settings.rememberPassphrase = remember;
		this.settings.savedPassphrase = remember ? this.sessionPassphrase ?? "" : "";
		await this.savePluginData();
	}

	async resetSyncIndex(): Promise<void> {
		this.stateStore.clearAllEntries();
		this.stateStore.clearAllPendingUploads();
		this.stateStore.clearAllPendingDownloads();
		this.stateStore.clearPendingRenames();
		await this.savePluginData();
	}

	reconfigureAutoSync(): void {
		if (this.autoSyncIntervalId !== null) {
			window.clearInterval(this.autoSyncIntervalId);
			this.autoSyncIntervalId = null;
		}

		if (
			this.settings.autoSyncEnabled &&
			this.settings.autoSyncIntervalMinutes >= 1
		) {
			const intervalMs =
				Math.max(1, Math.floor(this.settings.autoSyncIntervalMinutes)) * 60_000;
			this.autoSyncIntervalId = this.registerInterval(
				window.setInterval(() => {
					void this.syncNow({ silent: true });
				}, intervalMs)
			);
		}
	}

	private canRunSilentLifecycleSync(): boolean {
		if (!this.settings.tokens?.accessToken) {
			return false;
		}
		if (isEncryptedMode(this.settings.encryptionMode) && !this.sessionPassphrase) {
			return false;
		}
		return true;
	}

	private async runStartupSync(): Promise<void> {
		if (
			!this.settings.syncOnStartup ||
			!this.settings.tokens?.accessToken ||
			this.isQuitting
		) {
			return;
		}
		await this.syncNow({ silent: true });
	}

	private handleWorkspaceQuit(tasks: Tasks): void {
		if (this.autoSyncIntervalId !== null) {
			window.clearInterval(this.autoSyncIntervalId);
			this.autoSyncIntervalId = null;
		}
		if (this.modifyDebounceTimer !== null) {
			window.clearTimeout(this.modifyDebounceTimer);
			this.modifyDebounceTimer = null;
		}
		if (!this.settings.syncOnQuit) {
			return;
		}
		if (this.activeSyncPromise === null && !this.canRunSilentLifecycleSync()) {
			return;
		}
		tasks.add(() => this.runQuitSync());
	}

	private handleVisibilityHidden(): void {
		if (
			this.isQuitting ||
			!this.vaultReady ||
			!this.settings.syncOnQuit ||
			!this.canRunSilentLifecycleSync()
		) {
			return;
		}

		const hadPendingDebounce = this.modifyDebounceTimer !== null;

		if (!Platform.isDesktop || Platform.isMobile || Platform.isMobileApp) {
			const now = Date.now();
			if (!hadPendingDebounce && now - this.lastBackgroundSyncAt < 15_000) {
				return;
			}
			this.lastBackgroundSyncAt = now;
			void this.runQuitSync();
			return;
		}

		if (hadPendingDebounce) {
			if (this.modifyDebounceTimer !== null) {
				window.clearTimeout(this.modifyDebounceTimer);
				this.modifyDebounceTimer = null;
			}
			void this.syncNow({ silent: true });
		}
	}

	async runQuitSync(): Promise<void> {
		if (this.modifyDebounceTimer !== null) {
			window.clearTimeout(this.modifyDebounceTimer);
			this.modifyDebounceTimer = null;
		}
		if (this.isQuitting) {
			return;
		}

		this.isQuitting = true;
		let timeoutId: number | null = null;

		try {
			const syncTask =
				this.activeSyncPromise ??
				(this.canRunSilentLifecycleSync()
					? this.syncNow({ silent: true, suppressNotices: true })
					: Promise.resolve(null));

			const timeoutSeconds = Math.min(
				120,
				Math.max(3, Math.floor(this.settings.syncOnQuitTimeoutSeconds || 15))
			);
			const timeoutMs = timeoutSeconds * 1000;

			const timeoutPromise = new Promise<void>((resolve) => {
				timeoutId = window.setTimeout(() => {
					timeoutId = null;
					this.activeSyncAbortController?.abort();
					resolve();
				}, timeoutMs);
			});

			await Promise.race([
				syncTask.then(
					() => undefined,
					() => undefined
				),
				timeoutPromise,
			]);
		} finally {
			if (timeoutId !== null) {
				window.clearTimeout(timeoutId);
				timeoutId = null;
			}
			this.isQuitting = false;
		}
	}

	private scheduleDebouncedSync(vaultPath: string): void {
		if (!this.vaultReady) {
			return;
		}
		if (!this.settings.autoSyncEnabled || !this.settings.tokens) {
			return;
		}
		if (this.settings.syncOnModifyDebounceSeconds <= 0) {
			return;
		}
		if (this.engine.isSyncing()) {
			return;
		}
		if (
			!vaultPath ||
			vaultPath.endsWith(".ogdtmp") ||
			vaultPath.endsWith(".ogdpart") ||
			isPathExcluded(
				vaultPath,
				this.settings.excludePatterns,
				this.app.vault.configDir
			)
		) {
			return;
		}

		if (this.modifyDebounceTimer !== null) {
			window.clearTimeout(this.modifyDebounceTimer);
		}

		const delayMs = this.settings.syncOnModifyDebounceSeconds * 1000;
		this.modifyDebounceTimer = window.setTimeout(() => {
			this.modifyDebounceTimer = null;
			if (!this.engine.isSyncing() && this.settings.autoSyncEnabled) {
				void this.syncNow({ silent: true });
			}
		}, delayMs);
	}

	private setStatusBar(
		text: string,
		tooltip?: string,
		state: "idle" | "syncing" | "error" = "idle"
	): void {
		if (!this.statusBarEl) {
			return;
		}
		this.statusBarEl.setText(text);
		this.statusBarEl.toggleClass("is-syncing", state === "syncing");
		this.statusBarEl.toggleClass("is-error", state === "error");
		if (tooltip) {
			this.statusBarEl.setAttr("aria-label", tooltip);
			this.statusBarEl.setAttr("title", tooltip);
		} else {
			this.statusBarEl.removeAttribute("aria-label");
			this.statusBarEl.removeAttribute("title");
		}
	}

	private setRibbonSyncing(syncing: boolean): void {
		if (!this.ribbonIconEl) {
			return;
		}
		setIcon(this.ribbonIconEl, syncing ? "refresh-cw" : "cloud");
		this.ribbonIconEl.toggleClass("ogd-ribbon-syncing", syncing);
	}

	private handleSyncProgress(ev: SyncProgressEvent): void {
		switch (ev.phase) {
			case "scanning":
				this.setStatusBar("Drive sync: scanning...", ev.message, "syncing");
				break;
			case "planning":
				this.setStatusBar("Drive sync: planning...", ev.message, "syncing");
				break;
			case "transferring": {
				if (ev.totalBytes > 0) {
					const pct = Math.min(
						100,
						Math.round((ev.transferredBytes / ev.totalBytes) * 100)
					);
					this.setStatusBar(
						`Drive sync: ${pct}% (${formatMegabytes(
							ev.transferredBytes
						)} / ${formatMegabytes(ev.totalBytes)} MB)`,
						ev.currentPath ? `${ev.message} (${ev.currentPath})` : ev.message,
						"syncing"
					);
				} else if (ev.totalFiles > 0) {
					this.setStatusBar(
						`Drive sync: ${ev.completedFiles}/${ev.totalFiles} files`,
						ev.message,
						"syncing"
					);
				} else {
					this.setStatusBar("Drive sync: transferring...", ev.message, "syncing");
				}
				break;
			}
			case "completed":
				this.setStatusBar(
					`Drive sync: synced ${formatTimeHHMM(Date.now())}`,
					ev.message,
					"idle"
				);
				break;
			case "error":
				this.setStatusBar("Drive sync: error", ev.message, "error");
				break;
		}
	}

	private promptForPassphrase(): Promise<PassphrasePromptResult | null> {
		return new Promise((resolve) => {
			new PassphrasePromptModal(this.app, {
				defaultRemember: this.settings.rememberPassphrase,
				onSubmit: (result) => {
					resolve(result);
				},
				onCancel: () => {
					resolve(null);
				},
			}).open();
		});
	}

	async syncNow(options?: {
		silent?: boolean;
		suppressNotices?: boolean;
	}): Promise<SyncRunSummary | null> {
		const silent = options?.silent ?? false;
		const suppressNotices = options?.suppressNotices ?? false;

		if (!this.settings.tokens?.accessToken) {
			if (!silent && !suppressNotices) {
				new Notice("Sign in to Google Drive in plugin settings before syncing.");
			}
			return null;
		}

		if (this.engine.isSyncing()) {
			if (!silent && !suppressNotices) {
				new Notice("Google Drive sync is already running.");
			}
			return null;
		}

		if (isEncryptedMode(this.settings.encryptionMode) && !this.sessionPassphrase) {
			if (silent) {
				this.setStatusBar(
					"Drive sync: locked",
					"Enter your encryption passphrase to run automatic sync."
				);
				return null;
			}
			const promptResult = await this.promptForPassphrase();
			if (!promptResult) {
				return null;
			}
			this.sessionPassphrase = promptResult.passphrase;
			if (promptResult.remember !== this.settings.rememberPassphrase) {
				this.settings.rememberPassphrase = promptResult.remember;
			}
			if (this.settings.rememberPassphrase) {
				this.settings.savedPassphrase = promptResult.passphrase;
			}
			await this.savePluginData();
		}

		const abortController = new AbortController();
		this.activeSyncAbortController = abortController;
		this.setRibbonSyncing(true);
		this.setStatusBar("Drive sync: starting...", undefined, "syncing");

		const runPromise = (async (): Promise<SyncRunSummary | null> => {
			try {
				const summary = await this.engine.runSync(abortController.signal);
				this.lastSummary = summary;
				this.settingTab?.update();
				this.setStatusBar(`Drive sync: synced ${formatTimeHHMM(summary.finishedAt)}`);

				const hasIssues =
					summary.errors.length > 0 ||
					summary.conflicts.length > 0 ||
					summary.skippedMobileLimit.length > 0;
				if ((!silent || hasIssues) && !suppressNotices) {
					const parts = [
						`+${summary.uploaded} up`,
						`+${summary.downloaded} down`,
					];
					if (summary.renamedLocal + summary.renamedRemote > 0) {
						parts.push(
							`${summary.renamedLocal + summary.renamedRemote} renamed`
						);
					}
					if (summary.deletedLocal + summary.deletedRemote > 0) {
						parts.push(
							`${summary.deletedLocal + summary.deletedRemote} deleted`
						);
					}
					if (summary.conflicts.length > 0) {
						parts.push(`${summary.conflicts.length} conflict(s)`);
					}
					if (summary.skippedMobileLimit.length > 0) {
						parts.push(`${summary.skippedMobileLimit.length} skipped (mobile limit)`);
					}
					if (summary.errors.length > 0) {
						parts.push(`${summary.errors.length} error(s)`);
					}
					new Notice(`Drive sync finished: ${parts.join(", ")}.`);
				}
				return summary;
			} catch (err) {
				if (err instanceof PassphraseMismatchError) {
					this.sessionPassphrase = null;
					this.setStatusBar(
						"Drive sync: wrong passphrase",
						"Encryption passphrase does not match the remote vault.",
						"error"
					);
					if (!suppressNotices) {
						new Notice(
							"Passphrase mismatch: the passphrase does not match your encrypted Google Drive vault. No files were modified."
						);
					}
					return null;
				}
				const msg = extractErrorMessage(err);
				this.setStatusBar("Drive sync: error", msg, "error");
				if (!silent && !suppressNotices) {
					new Notice(`Google Drive sync failed: ${msg}`);
				}
				return null;
			} finally {
				if (this.activeSyncAbortController === abortController) {
					this.activeSyncAbortController = null;
				}
				this.setRibbonSyncing(false);
			}
		})();

		this.activeSyncPromise = runPromise;
		try {
			return await runPromise;
		} finally {
			if (this.activeSyncPromise === runPromise) {
				this.activeSyncPromise = null;
			}
		}
	}

	async startAuthFlow(): Promise<boolean> {
		const clientId = this.settings.clientId.trim();
		const clientSecret = this.settings.clientSecret.trim();

		if (!clientId) {
			new Notice(
				"Enter your Google OAuth Client ID in Drive E2EE Sync settings first."
			);
			return false;
		}

		if (this.activeAuthAbortController) {
			this.activeAuthAbortController.abort();
			this.activeAuthAbortController = null;
		}
		this.clearPendingPkce(false);

		let method: OAuthMethod = this.settings.oauthMethod;
		if (method === "pkce-loopback" && (!Platform.isDesktop || Platform.isMobileApp)) {
			method = "pkce-manual";
		}

		try {
			if (method === "pkce-loopback") {
				new Notice("Opening your browser for Google Drive sign-in...");
				const tokens = await runDesktopLoopbackAuth(this.httpClient, {
					clientId,
					clientSecret,
					scopeMode: this.settings.driveScope,
					openBrowser: (url: string) => {
						window.open(url);
					},
				});
				this.settings.tokens = tokens;
				await this.savePluginData();
				this.settingTab?.update();
				new Notice("Signed in to Google Drive.");
				return true;
			}

			if (method === "pkce-manual") {
				const pkce = await buildPkceAuthRequest({
					clientId,
					scopeMode: this.settings.driveScope,
					redirectUri: MANUAL_PKCE_REDIRECT_URI,
				});

				return await new Promise<boolean>((resolve) => {
					let settled = false;
					const settle = (ok: boolean): void => {
						if (settled) {
							return;
						}
						settled = true;
						if (this.pendingPkceAuth?.state === pkce.state) {
							this.pendingPkceAuth = null;
						}
						resolve(ok);
					};

					const modal = new ManualAuthCodeModal(
						this.app,
						pkce.authUrl,
						(input) => {
							void this.finishManualPkceAuth(
								input,
								pkce.codeVerifier,
								pkce.state,
								MANUAL_PKCE_REDIRECT_URI
							).then(settle);
						},
						() => {
							settle(false);
						}
					);
					this.pendingPkceAuth = {
						codeVerifier: pkce.codeVerifier,
						state: pkce.state,
						redirectUri: MANUAL_PKCE_REDIRECT_URI,
						modal,
						resolve: settle,
					};
					window.open(pkce.authUrl);
					modal.open();
				});
			}

			// method === "device-code"
			const abortController = new AbortController();
			this.activeAuthAbortController = abortController;

			const prompt = await startDeviceCodeAuth(this.httpClient, {
				clientId,
				scopeMode: this.settings.driveScope,
			});

			const modal = new DeviceCodeAuthModal(this.app, prompt, () => {
				abortController.abort();
			});
			modal.open();

			try {
				const tokens = await pollDeviceCodeTokens(this.httpClient, {
					clientId,
					clientSecret,
					deviceCode: prompt.deviceCode,
					intervalSeconds: prompt.intervalSeconds,
					signal: abortController.signal,
				});
				modal.markCompleted();
				modal.close();
				this.settings.tokens = tokens;
				await this.savePluginData();
				this.settingTab?.update();
				new Notice("Signed in to Google Drive.");
				return true;
			} catch (err) {
				if (abortController.signal.aborted) {
					new Notice("Google Drive sign-in cancelled.");
					return false;
				}
				const msg = extractErrorMessage(err);
				modal.setStatus(`Sign-in failed: ${msg}`);
				new Notice(`Google Drive sign-in failed: ${msg}`);
				return false;
			} finally {
				if (this.activeAuthAbortController === abortController) {
					this.activeAuthAbortController = null;
				}
			}
		} catch (err) {
			new Notice(`Google Drive sign-in failed: ${extractErrorMessage(err)}`);
			return false;
		}
	}

	private async finishManualPkceAuth(
		callbackInput: string,
		codeVerifier: string,
		expectedState: string,
		redirectUri: string
	): Promise<boolean> {
		try {
			const code = parseAuthCallbackInput(callbackInput, expectedState);
			const tokens = await exchangeAuthCodeForTokens(this.httpClient, {
				clientId: this.settings.clientId.trim(),
				clientSecret: this.settings.clientSecret.trim(),
				code,
				codeVerifier,
				redirectUri,
			});
			this.settings.tokens = tokens;
			this.pendingPkceAuth = null;
			await this.savePluginData();
			this.settingTab?.update();
			new Notice("Signed in to Google Drive.");
			return true;
		} catch (err) {
			new Notice(`Could not complete sign-in: ${extractErrorMessage(err)}`);
			return false;
		}
	}

	private clearPendingPkce(result: boolean): void {
		const pending = this.pendingPkceAuth;
		if (!pending) {
			return;
		}
		this.pendingPkceAuth = null;
		pending.modal?.markCompletedAndClose();
		pending.resolve(result);
	}

	private async handleProtocolAuthCallback(
		params: ObsidianProtocolData
	): Promise<void> {
		const pending = this.pendingPkceAuth;
		if (!pending) {
			new Notice("Received Google Drive callback with no active sign-in session.");
			return;
		}

		const query = new URLSearchParams();
		for (const [key, value] of Object.entries(params)) {
			if (key !== "action" && typeof value === "string") {
				query.set(key, value);
			}
		}
		const callbackUrl = `obsidian://${PROTOCOL_AUTH_ACTION}?${query.toString()}`;
		const success = await this.finishManualPkceAuth(
			callbackUrl,
			pending.codeVerifier,
			pending.state,
			pending.redirectUri
		);
		pending.modal?.markCompletedAndClose();
		pending.resolve(success);
	}

	async signOut(): Promise<void> {
		if (this.activeAuthAbortController) {
			this.activeAuthAbortController.abort();
			this.activeAuthAbortController = null;
		}
		this.clearPendingPkce(false);
		this.settings.tokens = null;
		await this.savePluginData();
		this.settingTab?.update();
		this.setStatusBar("Drive sync: signed out");
		new Notice("Signed out of Google Drive.");
	}

	openMigrationModal(): void {
		if (!this.settings.tokens?.accessToken) {
			new Notice("Sign in to Google Drive before migrating your remote vault.");
			return;
		}
		if (this.engine.isSyncing()) {
			new Notice("Wait for the current sync to finish before migrating.");
			return;
		}

		new ConfirmModeMigrationModal(this.app, {
			currentMode: this.settings.encryptionMode,
			currentEncryptFilenames: this.settings.encryptFilenames,
			hasExistingPassphrase: Boolean(this.sessionPassphrase),
			onConfirm: (req) => {
				void this.migrateMode(
					req.targetMode,
					req.passphrase,
					req.targetEncryptFilenames
				);
			},
		}).open();
	}

	openRotatePassphraseModal(): void {
		if (!this.settings.tokens?.accessToken) {
			new Notice("Sign in to Google Drive before rotating your passphrase.");
			return;
		}
		if (this.settings.encryptionMode !== "pqc") {
			new Notice(
				"Zero-upload passphrase rotation requires post-quantum hybrid (PQC) storage mode."
			);
			return;
		}
		if (this.engine.isSyncing()) {
			new Notice("Wait for the current sync to finish before rotating your passphrase.");
			return;
		}

		new RotatePassphraseModal(this.app, {
			defaultRemember: this.settings.rememberPassphrase,
			onConfirm: (result) => {
				void this.rotatePassphrase(
					result.oldPassphrase,
					result.newPassphrase,
					result.remember
				);
			},
		}).open();
	}

	async rotatePassphrase(
		oldPassphrase: string,
		newPassphrase: string,
		remember: boolean
	): Promise<boolean> {
		if (!this.settings.tokens?.accessToken) {
			new Notice("Sign in to Google Drive before rotating your passphrase.");
			return false;
		}
		if (this.settings.encryptionMode !== "pqc") {
			new Notice(
				"Zero-upload passphrase rotation requires post-quantum hybrid (PQC) storage mode."
			);
			return false;
		}
		if (this.engine.isSyncing()) {
			new Notice("A sync operation is already in progress.");
			return false;
		}

		const abortController = new AbortController();
		this.activeSyncAbortController = abortController;
		this.setRibbonSyncing(true);
		this.setStatusBar(
			"Drive sync: rotating passphrase...",
			"Re-wrapping post-quantum vault keyring on Google Drive.",
			"syncing"
		);
		const progressNotice = new Notice(
			"Rotating post-quantum vault passphrase (re-wrapping keyring only)...",
			0
		);

		try {
			const rotated = await this.engine.rotatePqcPassphrase(
				oldPassphrase,
				newPassphrase,
				abortController.signal
			);
			this.sessionPassphrase = newPassphrase;
			this.settings.rememberPassphrase = remember;
			this.settings.savedPassphrase = remember ? newPassphrase : "";
			await this.savePluginData();

			progressNotice.hide();
			this.setStatusBar(
				`Drive sync: key rotated ${formatTimeHHMM(Date.now())}`,
				`Active PQC keyring ID: ${rotated.keyId}`
			);
			new Notice(
				`Post-quantum passphrase rotated (key ${rotated.keyId}). Zero user files were re-uploaded.`
			);
			return true;
		} catch (err) {
			progressNotice.hide();
			if (err instanceof PassphraseMismatchError) {
				this.setStatusBar(
					"Drive sync: wrong passphrase",
					"Current passphrase did not match the remote PQC keyring.",
					"error"
				);
				new Notice(
					"Current passphrase is incorrect. Remote keyring was not modified."
				);
				return false;
			}
			const msg = extractErrorMessage(err);
			this.setStatusBar("Drive sync: error", msg, "error");
			new Notice(`Passphrase rotation failed: ${msg}`);
			return false;
		} finally {
			if (this.activeSyncAbortController === abortController) {
				this.activeSyncAbortController = null;
			}
			this.setRibbonSyncing(false);
		}
	}

	async migrateMode(
		targetMode: EncryptionMode,
		passphrase: string | null,
		targetEncryptFilenames: boolean
	): Promise<SyncRunSummary | null> {
		if (!this.settings.tokens?.accessToken) {
			new Notice("Sign in to Google Drive before migrating.");
			return null;
		}
		if (this.engine.isSyncing()) {
			new Notice("A sync operation is already in progress.");
			return null;
		}

		const needsPassphrase = isEncryptedMode(targetMode);
		const effectivePassphrase = needsPassphrase
			? passphrase || this.sessionPassphrase
			: null;

		if (needsPassphrase && !effectivePassphrase) {
			new Notice("An encryption passphrase is required to migrate to an encrypted mode.");
			return null;
		}

		if (needsPassphrase && effectivePassphrase) {
			this.sessionPassphrase = effectivePassphrase;
			if (this.settings.rememberPassphrase) {
				this.settings.savedPassphrase = effectivePassphrase;
				await this.savePluginData();
			}
		}

		const abortController = new AbortController();
		this.activeSyncAbortController = abortController;
		this.setRibbonSyncing(true);
		const progressNotice = new Notice(
			`Migrating remote Google Drive vault to ${describeModeShort(targetMode)} mode...`,
			0
		);

		try {
			const summary = await this.engine.migrateEncryptionMode(
				targetMode,
				effectivePassphrase,
				abortController.signal,
				targetEncryptFilenames
			);
			this.lastSummary = summary;
			this.settingTab?.update();
			this.setStatusBar(`Drive sync: synced ${formatTimeHHMM(summary.finishedAt)}`);
			progressNotice.hide();
			new Notice("Encryption mode migration completed.");
			new SyncSummaryModal(this.app, summary).open();
			return summary;
		} catch (err) {
			progressNotice.hide();
			const msg = extractErrorMessage(err);
			this.setStatusBar("Drive sync: error", msg, "error");
			new Notice(`Migration failed: ${msg}`);
			return null;
		} finally {
			if (this.activeSyncAbortController === abortController) {
				this.activeSyncAbortController = null;
			}
			this.setRibbonSyncing(false);
		}
	}
}
